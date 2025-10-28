use std::io;
use std::net::{SocketAddr, UdpSocket};

pub type Result<T> = std::result::Result<T, DnsError>;

#[derive(Debug)]
pub enum DnsError {
    BufferError(String),
    IoError(io::Error),
    InvalidResponse(String),
    ParseError(String),
}

impl std::fmt::Display for DnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsError::BufferError(msg) => write!(f, "Buffer error: {msg}"),
            DnsError::IoError(err) => write!(f, "I/O error: {err}"),
            DnsError::InvalidResponse(msg) => write!(f, "Invalid response: {msg}"),
            DnsError::ParseError(msg) => write!(f, "Parse error: {msg}"),
        }
    }
}

impl std::error::Error for DnsError {}

impl From<io::Error> for DnsError {
    fn from(err: io::Error) -> Self {
        DnsError::IoError(err)
    }
}

#[derive(Debug)]
pub struct BytePacketBuffer {
    pub buf: [u8; 512],
    pub pos: usize,
}

impl BytePacketBuffer {
    pub fn new() -> BytePacketBuffer {
        BytePacketBuffer {
            buf: [0; 512],
            pos: 0,
        }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn step(&mut self, pos: usize) -> Result<()> {
        if pos >= 512 {
            return Err(DnsError::BufferError("Position out of bounds".to_string()));
        }
        self.pos = pos;
        Ok(())
    }

    pub fn read(&mut self) -> Result<u8> {
        if self.pos >= 512 {
            return Err(DnsError::BufferError("End of buffer".to_string()));
        }
        let res = self.buf[self.pos];
        self.pos += 1;
        Ok(res)
    }

    pub fn get(&self, pos: usize) -> Result<u8> {
        if pos >= 512 {
            return Err(DnsError::BufferError("Position out of bounds".to_string()));
        }
        Ok(self.buf[pos])
    }

    pub fn get_range(&self, start: usize, len: usize) -> Result<&[u8]> {
        if start + len > 512 {
            return Err(DnsError::BufferError("Range out of bounds".to_string()));
        }
        Ok(&self.buf[start..start + len])
    }

    pub fn read_u16(&mut self) -> Result<u16> {
        let high = self.read()? as u16;
        let low = self.read()? as u16;
        Ok((high << 8) | low)
    }

    pub fn read_u32(&mut self) -> Result<u32> {
        let high = self.read_u16()? as u32;
        let low = self.read_u16()? as u32;
        Ok((high << 16) | low)
    }

    /// Read a DNS name (with compression support)
    pub fn read_qname(&mut self, outstr: &mut String) -> Result<()> {
        let mut pos = self.pos();
        let mut jumped = false;
        let max_jumps = 5;
        let mut jumps_performed = 0;
        let mut delim = "";

        loop {
            if jumps_performed > max_jumps {
                return Err(DnsError::ParseError(
                    "Limit of 5 jumps exceeded".to_string(),
                ));
            }

            let len = self.get(pos)?;

            // Check for compression (two high bits set)
            if (len & 0xC0) == 0xC0 {
                if !jumped {
                    self.step(pos + 2)?;
                }

                let b2 = self.get(pos + 1)?;
                let offset = (((len as u16) ^ 0xC0) << 8) | (b2 as u16);
                pos = offset as usize;
                jumped = true;
                jumps_performed += 1;
                continue;
            }

            pos += 1;

            if len == 0 {
                break;
            }

            outstr.push_str(delim);

            let str_buffer = self.get_range(pos, len as usize)?;
            outstr.push_str(&String::from_utf8_lossy(str_buffer));

            delim = ".";
            pos += len as usize;
        }

        if !jumped {
            self.step(pos)?;
        }

        Ok(())
    }

    pub fn write(&mut self, val: u8) -> Result<()> {
        if self.pos >= 512 {
            return Err(DnsError::BufferError("End of buffer".to_string()));
        }
        self.buf[self.pos] = val;
        self.pos += 1;
        Ok(())
    }

    pub fn write_u16(&mut self, val: u16) -> Result<()> {
        self.write((val >> 8) as u8)?;
        self.write((val & 0xFF) as u8)?;
        Ok(())
    }

    pub fn write_u32(&mut self, val: u32) -> Result<()> {
        self.write_u16((val >> 16) as u16)?;
        self.write_u16((val & 0xFFFF) as u16)?;
        Ok(())
    }

    pub fn write_qname(&mut self, qname: &str) -> Result<()> {
        for label in qname.split('.') {
            let len = label.len();
            if len > 0x3f {
                return Err(DnsError::ParseError(
                    "Single label exceeds 63 characters".to_string(),
                ));
            }

            self.write(len as u8)?;
            for b in label.as_bytes() {
                self.write(*b)?;
            }
        }

        self.write(0)?;
        Ok(())
    }
}

impl Default for BytePacketBuffer {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ResultCode {
    NoError = 0,
    FormErr = 1,
    ServFail = 2,
    NxDomain = 3,
    NotImp = 4,
    Refused = 5,
}

impl ResultCode {
    pub fn from_num(num: u8) -> ResultCode {
        match num {
            1 => ResultCode::FormErr,
            2 => ResultCode::ServFail,
            3 => ResultCode::NxDomain,
            4 => ResultCode::NotImp,
            5 => ResultCode::Refused,
            _ => ResultCode::NoError,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DnsHeader {
    pub id: u16,
    pub recursion_desired: bool,
    pub truncated_message: bool,
    pub authoritative_answer: bool,
    pub opcode: u8,
    pub response: bool,
    pub rescode: ResultCode,
    pub checking_disabled: bool,
    pub authed_data: bool,
    pub z: bool,
    pub recursion_available: bool,
    pub questions: u16,
    pub answers: u16,
    pub authoritative_entries: u16,
    pub resource_entries: u16,
}

impl DnsHeader {
    pub fn new() -> DnsHeader {
        DnsHeader {
            id: 0,
            recursion_desired: false,
            truncated_message: false,
            authoritative_answer: false,
            opcode: 0,
            response: false,
            rescode: ResultCode::NoError,
            checking_disabled: false,
            authed_data: false,
            z: false,
            recursion_available: false,
            questions: 0,
            answers: 0,
            authoritative_entries: 0,
            resource_entries: 0,
        }
    }

    pub fn read(&mut self, buffer: &mut BytePacketBuffer) -> Result<()> {
        self.id = buffer.read_u16()?;

        let flags = buffer.read_u16()?;
        let a = (flags >> 8) as u8;
        let b = (flags & 0xFF) as u8;

        self.recursion_desired = (a & (1 << 0)) > 0;
        self.truncated_message = (a & (1 << 1)) > 0;
        self.authoritative_answer = (a & (1 << 2)) > 0;
        self.opcode = (a >> 3) & 0x0F;
        self.response = (a & (1 << 7)) > 0;

        self.rescode = ResultCode::from_num(b & 0x0F);
        self.checking_disabled = (b & (1 << 4)) > 0;
        self.authed_data = (b & (1 << 5)) > 0;
        self.z = (b & (1 << 6)) > 0;
        self.recursion_available = (b & (1 << 7)) > 0;

        self.questions = buffer.read_u16()?;
        self.answers = buffer.read_u16()?;
        self.authoritative_entries = buffer.read_u16()?;
        self.resource_entries = buffer.read_u16()?;

        Ok(())
    }

    pub fn write(&self, buffer: &mut BytePacketBuffer) -> Result<()> {
        buffer.write_u16(self.id)?;

        let mut flags1 = 0u8;
        if self.recursion_desired {
            flags1 |= 1 << 0;
        }
        if self.truncated_message {
            flags1 |= 1 << 1;
        }
        if self.authoritative_answer {
            flags1 |= 1 << 2;
        }
        flags1 |= (self.opcode << 3) & 0x78;
        if self.response {
            flags1 |= 1 << 7;
        }

        let mut flags2 = (self.rescode as u8) & 0x0F;
        if self.checking_disabled {
            flags2 |= 1 << 4;
        }
        if self.authed_data {
            flags2 |= 1 << 5;
        }
        if self.z {
            flags2 |= 1 << 6;
        }
        if self.recursion_available {
            flags2 |= 1 << 7;
        }

        buffer.write(flags1)?;
        buffer.write(flags2)?;
        buffer.write_u16(self.questions)?;
        buffer.write_u16(self.answers)?;
        buffer.write_u16(self.authoritative_entries)?;
        buffer.write_u16(self.resource_entries)?;

        Ok(())
    }
}

impl Default for DnsHeader {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(PartialEq, Eq, Debug, Clone, Hash, Copy)]
pub enum QueryType {
    Unknown(u16),
    A,
    NS,
    CNAME,
    MX,
    AAAA,
}

impl QueryType {
    pub fn to_num(&self) -> u16 {
        match *self {
            QueryType::Unknown(x) => x,
            QueryType::A => 1,
            QueryType::NS => 2,
            QueryType::CNAME => 5,
            QueryType::MX => 15,
            QueryType::AAAA => 28,
        }
    }

    pub fn from_num(num: u16) -> QueryType {
        match num {
            1 => QueryType::A,
            2 => QueryType::NS,
            5 => QueryType::CNAME,
            15 => QueryType::MX,
            28 => QueryType::AAAA,
            _ => QueryType::Unknown(num),
        }
    }
}

impl std::fmt::Display for QueryType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            QueryType::A => write!(f, "A"),
            QueryType::NS => write!(f, "NS"),
            QueryType::CNAME => write!(f, "CNAME"),
            QueryType::MX => write!(f, "MX"),
            QueryType::AAAA => write!(f, "AAAA"),
            QueryType::Unknown(x) => write!(f, "Unknown({x})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: QueryType,
}

impl DnsQuestion {
    pub fn new(name: String, qtype: QueryType) -> DnsQuestion {
        DnsQuestion { name, qtype }
    }

    pub fn read(&mut self, buffer: &mut BytePacketBuffer) -> Result<()> {
        buffer.read_qname(&mut self.name)?;
        self.qtype = QueryType::from_num(buffer.read_u16()?);
        let _ = buffer.read_u16()?;
        Ok(())
    }

    pub fn write(&self, buffer: &mut BytePacketBuffer) -> Result<()> {
        buffer.write_qname(&self.name)?;
        buffer.write_u16(self.qtype.to_num())?;
        buffer.write_u16(1)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRecord {
    Unknown {
        domain: String,
        qtype: u16,
        data_len: u16,
        ttl: u32,
    },
    A {
        domain: String,
        addr: std::net::Ipv4Addr,
        ttl: u32,
    },
    NS {
        domain: String,
        host: String,
        ttl: u32,
    },
    CNAME {
        domain: String,
        host: String,
        ttl: u32,
    },
    MX {
        domain: String,
        priority: u16,
        host: String,
        ttl: u32,
    },
    AAAA {
        domain: String,
        addr: std::net::Ipv6Addr,
        ttl: u32,
    },
}

impl DnsRecord {
    pub fn read(buffer: &mut BytePacketBuffer) -> Result<DnsRecord> {
        let mut domain = String::new();
        buffer.read_qname(&mut domain)?;

        let qtype_num = buffer.read_u16()?;
        let qtype = QueryType::from_num(qtype_num);
        let _ = buffer.read_u16()?;
        let ttl = buffer.read_u32()?;
        let data_len = buffer.read_u16()?;

        match qtype {
            QueryType::A => {
                let raw_addr = buffer.read_u32()?;
                let addr = std::net::Ipv4Addr::new(
                    ((raw_addr >> 24) & 0xFF) as u8,
                    ((raw_addr >> 16) & 0xFF) as u8,
                    ((raw_addr >> 8) & 0xFF) as u8,
                    (raw_addr & 0xFF) as u8,
                );

                Ok(DnsRecord::A { domain, addr, ttl })
            }
            QueryType::AAAA => {
                let raw_addr1 = buffer.read_u32()?;
                let raw_addr2 = buffer.read_u32()?;
                let raw_addr3 = buffer.read_u32()?;
                let raw_addr4 = buffer.read_u32()?;
                let addr = std::net::Ipv6Addr::new(
                    ((raw_addr1 >> 16) & 0xFFFF) as u16,
                    (raw_addr1 & 0xFFFF) as u16,
                    ((raw_addr2 >> 16) & 0xFFFF) as u16,
                    (raw_addr2 & 0xFFFF) as u16,
                    ((raw_addr3 >> 16) & 0xFFFF) as u16,
                    (raw_addr3 & 0xFFFF) as u16,
                    ((raw_addr4 >> 16) & 0xFFFF) as u16,
                    (raw_addr4 & 0xFFFF) as u16,
                );

                Ok(DnsRecord::AAAA { domain, addr, ttl })
            }
            QueryType::NS => {
                let mut ns = String::new();
                buffer.read_qname(&mut ns)?;

                Ok(DnsRecord::NS {
                    domain,
                    host: ns,
                    ttl,
                })
            }
            QueryType::CNAME => {
                let mut cname = String::new();
                buffer.read_qname(&mut cname)?;

                Ok(DnsRecord::CNAME {
                    domain,
                    host: cname,
                    ttl,
                })
            }
            QueryType::MX => {
                let priority = buffer.read_u16()?;
                let mut mx = String::new();
                buffer.read_qname(&mut mx)?;

                Ok(DnsRecord::MX {
                    domain,
                    priority,
                    host: mx,
                    ttl,
                })
            }
            QueryType::Unknown(_) => {
                buffer.step(buffer.pos() + data_len as usize)?;

                Ok(DnsRecord::Unknown {
                    domain,
                    qtype: qtype_num,
                    data_len,
                    ttl,
                })
            }
        }
    }

    pub fn write(&self, buffer: &mut BytePacketBuffer) -> Result<usize> {
        let start_pos = buffer.pos();

        match *self {
            DnsRecord::A {
                ref domain,
                ref addr,
                ttl,
            } => {
                buffer.write_qname(domain)?;
                buffer.write_u16(QueryType::A.to_num())?;
                buffer.write_u16(1)?;
                buffer.write_u32(ttl)?;
                buffer.write_u16(4)?;

                let octets = addr.octets();
                buffer.write(octets[0])?;
                buffer.write(octets[1])?;
                buffer.write(octets[2])?;
                buffer.write(octets[3])?;
            }
            DnsRecord::NS {
                ref domain,
                ref host,
                ttl,
            } => {
                buffer.write_qname(domain)?;
                buffer.write_u16(QueryType::NS.to_num())?;
                buffer.write_u16(1)?;
                buffer.write_u32(ttl)?;

                let pos = buffer.pos();
                buffer.write_u16(0)?;

                buffer.write_qname(host)?;

                let size = buffer.pos() - (pos + 2);
                buffer.step(pos)?;
                buffer.write_u16(size as u16)?;
                buffer.step(pos + 2 + size)?;
            }
            DnsRecord::CNAME {
                ref domain,
                ref host,
                ttl,
            } => {
                buffer.write_qname(domain)?;
                buffer.write_u16(QueryType::CNAME.to_num())?;
                buffer.write_u16(1)?;
                buffer.write_u32(ttl)?;

                let pos = buffer.pos();
                buffer.write_u16(0)?;

                buffer.write_qname(host)?;

                let size = buffer.pos() - (pos + 2);
                buffer.step(pos)?;
                buffer.write_u16(size as u16)?;
                buffer.step(pos + 2 + size)?;
            }
            DnsRecord::MX {
                ref domain,
                priority,
                ref host,
                ttl,
            } => {
                buffer.write_qname(domain)?;
                buffer.write_u16(QueryType::MX.to_num())?;
                buffer.write_u16(1)?;
                buffer.write_u32(ttl)?;

                let pos = buffer.pos();
                buffer.write_u16(0)?;

                buffer.write_u16(priority)?;
                buffer.write_qname(host)?;

                let size = buffer.pos() - (pos + 2);
                buffer.step(pos)?;
                buffer.write_u16(size as u16)?;
                buffer.step(pos + 2 + size)?;
            }
            DnsRecord::AAAA {
                ref domain,
                ref addr,
                ttl,
            } => {
                buffer.write_qname(domain)?;
                buffer.write_u16(QueryType::AAAA.to_num())?;
                buffer.write_u16(1)?;
                buffer.write_u32(ttl)?;
                buffer.write_u16(16)?;

                for octet in &addr.segments() {
                    buffer.write_u16(*octet)?;
                }
            }
            DnsRecord::Unknown { .. } => {
                println!("Skipping record: {self:?}");
            }
        }

        Ok(buffer.pos() - start_pos)
    }

    pub fn get_domain(&self) -> &str {
        match self {
            DnsRecord::A { domain, .. } => domain,
            DnsRecord::AAAA { domain, .. } => domain,
            DnsRecord::NS { domain, .. } => domain,
            DnsRecord::CNAME { domain, .. } => domain,
            DnsRecord::MX { domain, .. } => domain,
            DnsRecord::Unknown { domain, .. } => domain,
        }
    }

    pub fn get_querytype(&self) -> QueryType {
        match self {
            DnsRecord::A { .. } => QueryType::A,
            DnsRecord::AAAA { .. } => QueryType::AAAA,
            DnsRecord::NS { .. } => QueryType::NS,
            DnsRecord::CNAME { .. } => QueryType::CNAME,
            DnsRecord::MX { .. } => QueryType::MX,
            DnsRecord::Unknown { qtype, .. } => QueryType::Unknown(*qtype),
        }
    }
}

impl std::fmt::Display for DnsRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsRecord::A { domain, addr, ttl } => {
                write!(f, "{domain:<30} {ttl:<8} A      {addr}")
            }
            DnsRecord::AAAA { domain, addr, ttl } => {
                write!(f, "{domain:<30} {ttl:<8} AAAA   {addr}")
            }
            DnsRecord::NS { domain, host, ttl } => {
                write!(f, "{domain:<30} {ttl:<8} NS     {host}")
            }
            DnsRecord::CNAME { domain, host, ttl } => {
                write!(f, "{domain:<30} {ttl:<8} CNAME  {host}")
            }
            DnsRecord::MX {
                domain,
                priority,
                host,
                ttl,
            } => {
                write!(f, "{domain:<30} {ttl:<8} MX     {priority} {host}")
            }
            DnsRecord::Unknown {
                domain, qtype, ttl, ..
            } => {
                write!(f, "{domain:<30} {ttl:<8} {qtype}     (unknown)")
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct DnsPacket {
    pub header: DnsHeader,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
    pub authorities: Vec<DnsRecord>,
    pub resources: Vec<DnsRecord>,
}

impl DnsPacket {
    pub fn new() -> DnsPacket {
        DnsPacket {
            header: DnsHeader::new(),
            questions: Vec::new(),
            answers: Vec::new(),
            authorities: Vec::new(),
            resources: Vec::new(),
        }
    }

    pub fn from_buffer(buffer: &mut BytePacketBuffer) -> Result<DnsPacket> {
        let mut result = DnsPacket::new();
        result.header.read(buffer)?;

        for _ in 0..result.header.questions {
            let mut question = DnsQuestion::new("".to_string(), QueryType::Unknown(0));
            question.read(buffer)?;
            result.questions.push(question);
        }

        for _ in 0..result.header.answers {
            let rec = DnsRecord::read(buffer)?;
            result.answers.push(rec);
        }
        for _ in 0..result.header.authoritative_entries {
            let rec = DnsRecord::read(buffer)?;
            result.authorities.push(rec);
        }
        for _ in 0..result.header.resource_entries {
            let rec = DnsRecord::read(buffer)?;
            result.resources.push(rec);
        }

        Ok(result)
    }

    pub fn write(&mut self, buffer: &mut BytePacketBuffer) -> Result<()> {
        self.header.questions = self.questions.len() as u16;
        self.header.answers = self.answers.len() as u16;
        self.header.authoritative_entries = self.authorities.len() as u16;
        self.header.resource_entries = self.resources.len() as u16;

        self.header.write(buffer)?;

        for question in &self.questions {
            question.write(buffer)?;
        }
        for rec in &self.answers {
            rec.write(buffer)?;
        }
        for rec in &self.authorities {
            rec.write(buffer)?;
        }
        for rec in &self.resources {
            rec.write(buffer)?;
        }

        Ok(())
    }
}

impl Default for DnsPacket {
    fn default() -> Self {
        Self::new()
    }
}

pub fn lookup(qname: &str, qtype: QueryType, server: SocketAddr) -> Result<DnsPacket> {
    let socket = UdpSocket::bind(("0.0.0.0", 43210))?;

    let mut packet = DnsPacket::new();
    packet.header.id = 6666;
    packet.header.questions = 1;
    packet.header.recursion_desired = true;
    packet
        .questions
        .push(DnsQuestion::new(qname.to_string(), qtype));

    let mut req_buffer = BytePacketBuffer::new();
    packet.write(&mut req_buffer)?;

    socket.send_to(&req_buffer.buf[0..req_buffer.pos], server)?;

    let mut res_buffer = BytePacketBuffer::new();
    socket.recv_from(&mut res_buffer.buf)?;

    DnsPacket::from_buffer(&mut res_buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_byte_packet_buffer_new() {
        let buffer = BytePacketBuffer::new();
        assert_eq!(buffer.pos(), 0);
        assert_eq!(buffer.buf[0], 0);
    }

    #[test]
    fn test_byte_packet_buffer_read_write() {
        let mut buffer = BytePacketBuffer::new();

        buffer.write(0x42).unwrap();
        assert_eq!(buffer.pos(), 1);

        buffer.step(0).unwrap();
        assert_eq!(buffer.read().unwrap(), 0x42);
        assert_eq!(buffer.pos(), 1);
    }

    #[test]
    fn test_byte_packet_buffer_u16() {
        let mut buffer = BytePacketBuffer::new();

        buffer.write_u16(0x1234).unwrap();
        buffer.step(0).unwrap();
        assert_eq!(buffer.read_u16().unwrap(), 0x1234);
    }

    #[test]
    fn test_byte_packet_buffer_u32() {
        let mut buffer = BytePacketBuffer::new();

        buffer.write_u32(0x12345678).unwrap();
        buffer.step(0).unwrap();
        assert_eq!(buffer.read_u32().unwrap(), 0x12345678);
    }

    #[test]
    fn test_byte_packet_buffer_qname() {
        let mut buffer = BytePacketBuffer::new();

        buffer.write_qname("google.com").unwrap();
        buffer.step(0).unwrap();

        let mut result = String::new();
        buffer.read_qname(&mut result).unwrap();
        assert_eq!(result, "google.com");
    }

    #[test]
    fn test_byte_packet_buffer_bounds() {
        let mut buffer = BytePacketBuffer::new();

        assert!(buffer.step(513).is_err());
        assert!(buffer.get(513).is_err());
    }

    #[test]
    fn test_query_type_conversion() {
        assert_eq!(QueryType::A.to_num(), 1);
        assert_eq!(QueryType::NS.to_num(), 2);
        assert_eq!(QueryType::CNAME.to_num(), 5);
        assert_eq!(QueryType::MX.to_num(), 15);
        assert_eq!(QueryType::AAAA.to_num(), 28);

        assert_eq!(QueryType::from_num(1), QueryType::A);
        assert_eq!(QueryType::from_num(2), QueryType::NS);
        assert_eq!(QueryType::from_num(5), QueryType::CNAME);
        assert_eq!(QueryType::from_num(15), QueryType::MX);
        assert_eq!(QueryType::from_num(28), QueryType::AAAA);

        match QueryType::from_num(999) {
            QueryType::Unknown(999) => (),
            _ => panic!("Expected Unknown(999)"),
        }
    }

    #[test]
    fn test_result_code() {
        assert_eq!(ResultCode::from_num(0), ResultCode::NoError);
        assert_eq!(ResultCode::from_num(1), ResultCode::FormErr);
        assert_eq!(ResultCode::from_num(2), ResultCode::ServFail);
        assert_eq!(ResultCode::from_num(3), ResultCode::NxDomain);
        assert_eq!(ResultCode::from_num(4), ResultCode::NotImp);
        assert_eq!(ResultCode::from_num(5), ResultCode::Refused);
        assert_eq!(ResultCode::from_num(99), ResultCode::NoError);
    }

    #[test]
    fn test_dns_header_new() {
        let header = DnsHeader::new();
        assert_eq!(header.id, 0);
        assert!(!header.response);
        assert!(!header.recursion_desired);
        assert_eq!(header.rescode, ResultCode::NoError);
        assert_eq!(header.questions, 0);
        assert_eq!(header.answers, 0);
    }

    #[test]
    fn test_dns_header_read_write() {
        let mut buffer = BytePacketBuffer::new();
        let mut header = DnsHeader::new();
        header.id = 12345;
        header.recursion_desired = true;
        header.response = true;
        header.questions = 1;
        header.answers = 2;

        header.write(&mut buffer).unwrap();
        buffer.step(0).unwrap();

        let mut read_header = DnsHeader::new();
        read_header.read(&mut buffer).unwrap();

        assert_eq!(read_header.id, 12345);
        assert!(read_header.recursion_desired);
        assert!(read_header.response);
        assert_eq!(read_header.questions, 1);
        assert_eq!(read_header.answers, 2);
    }

    #[test]
    fn test_dns_question_new() {
        let question = DnsQuestion::new("example.com".to_string(), QueryType::A);
        assert_eq!(question.name, "example.com");
        assert_eq!(question.qtype, QueryType::A);
    }

    #[test]
    fn test_dns_question_read_write() {
        let mut buffer = BytePacketBuffer::new();
        let question = DnsQuestion::new("test.com".to_string(), QueryType::MX);

        question.write(&mut buffer).unwrap();
        buffer.step(0).unwrap();

        let mut read_question = DnsQuestion::new("".to_string(), QueryType::Unknown(0));
        read_question.read(&mut buffer).unwrap();

        assert_eq!(read_question.name, "test.com");
        assert_eq!(read_question.qtype, QueryType::MX);
    }

    #[test]
    fn test_dns_packet_new() {
        let packet = DnsPacket::new();
        assert_eq!(packet.questions.len(), 0);
        assert_eq!(packet.answers.len(), 0);
        assert_eq!(packet.authorities.len(), 0);
        assert_eq!(packet.resources.len(), 0);
    }

    #[test]
    fn test_dns_record_display() {
        let record = DnsRecord::A {
            domain: "test.com".to_string(),
            addr: std::net::Ipv4Addr::new(192, 168, 1, 1),
            ttl: 300,
        };

        let display = format!("{record}");
        assert!(display.contains("test.com"));
        assert!(display.contains("192.168.1.1"));
        assert!(display.contains("300"));
    }

    #[test]
    fn test_dns_record_get_domain() {
        let record = DnsRecord::A {
            domain: "example.com".to_string(),
            addr: std::net::Ipv4Addr::new(1, 2, 3, 4),
            ttl: 3600,
        };

        assert_eq!(record.get_domain(), "example.com");
        assert_eq!(record.get_querytype(), QueryType::A);
    }

    #[test]
    fn test_ipv6_record() {
        let record = DnsRecord::AAAA {
            domain: "ipv6.example.com".to_string(),
            addr: std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            ttl: 7200,
        };

        assert_eq!(record.get_domain(), "ipv6.example.com");
        assert_eq!(record.get_querytype(), QueryType::AAAA);
    }

    #[test]
    fn test_mx_record() {
        let record = DnsRecord::MX {
            domain: "mail.example.com".to_string(),
            priority: 10,
            host: "mx1.example.com".to_string(),
            ttl: 1800,
        };

        let display = format!("{record}");
        assert!(display.contains("mail.example.com"));
        assert!(display.contains("mx1.example.com"));
        assert!(display.contains("10"));
    }

    #[test]
    fn test_error_display() {
        let buffer_err = DnsError::BufferError("Test error".to_string());
        assert_eq!(format!("{buffer_err}"), "Buffer error: Test error");

        let parse_err = DnsError::ParseError("Parse failed".to_string());
        assert_eq!(format!("{parse_err}"), "Parse error: Parse failed");
    }

    #[test]
    fn test_query_type_display() {
        assert_eq!(format!("{}", QueryType::A), "A");
        assert_eq!(format!("{}", QueryType::AAAA), "AAAA");
        assert_eq!(format!("{}", QueryType::Unknown(42)), "Unknown(42)");
    }
}
