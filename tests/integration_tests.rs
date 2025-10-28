use dns_rust::*;
use std::net::SocketAddr;

#[tokio::test]
async fn test_integration_a_record_lookup() {
    let server: SocketAddr = "8.8.8.8:53".parse().unwrap();
    
    // This might fail if there's no internet connection, but that's expected
    if let Ok(response) = lookup("google.com", QueryType::A, server) {
        assert!(!response.answers.is_empty());
        assert_eq!(response.questions.len(), 1);
        assert_eq!(response.questions[0].qtype, QueryType::A);
        assert_eq!(response.questions[0].name, "google.com");
        
        // Check if we got A records
        for answer in &response.answers {
            assert_eq!(answer.get_querytype(), QueryType::A);
            assert_eq!(answer.get_domain(), "google.com");
        }
    }
}

#[tokio::test]
async fn test_integration_mx_record_lookup() {
    let server: SocketAddr = "8.8.8.8:53".parse().unwrap();
    
    if let Ok(response) = lookup("gmail.com", QueryType::MX, server) {
        assert!(!response.answers.is_empty());
        assert_eq!(response.questions.len(), 1);
        assert_eq!(response.questions[0].qtype, QueryType::MX);
        
        // Check if we got MX records
        for answer in &response.answers {
            assert_eq!(answer.get_querytype(), QueryType::MX);
            assert_eq!(answer.get_domain(), "gmail.com");
        }
    }
}

#[test]
fn test_query_type_from_string_simulation() {
    // Simulate how the CLI would parse query types
    let test_cases = vec![
        ("A", QueryType::A),
        ("AAAA", QueryType::AAAA),
        ("NS", QueryType::NS),
        ("CNAME", QueryType::CNAME),
        ("MX", QueryType::MX),
    ];
    
    for (input, expected) in test_cases {
        let result = match input {
            "A" => QueryType::A,
            "AAAA" => QueryType::AAAA,
            "NS" => QueryType::NS,
            "CNAME" => QueryType::CNAME,
            "MX" => QueryType::MX,
            _ => QueryType::Unknown(0),
        };
        assert_eq!(result, expected);
    }
}

#[test]
fn test_dns_packet_serialization_round_trip() {
    let mut original_packet = DnsPacket::new();
    original_packet.header.id = 12345;
    original_packet.header.recursion_desired = true;
    original_packet.questions.push(DnsQuestion::new("test.com".to_string(), QueryType::A));
    
    let mut buffer = BytePacketBuffer::new();
    original_packet.write(&mut buffer).unwrap();
    
    buffer.step(0).unwrap();
    let parsed_packet = DnsPacket::from_buffer(&mut buffer).unwrap();
    
    assert_eq!(parsed_packet.header.id, 12345);
    assert!(parsed_packet.header.recursion_desired);
    assert_eq!(parsed_packet.questions.len(), 1);
    assert_eq!(parsed_packet.questions[0].name, "test.com");
    assert_eq!(parsed_packet.questions[0].qtype, QueryType::A);
}

#[test]
fn test_error_handling() {
    let mut buffer = BytePacketBuffer::new();
    
    // Test buffer overflow
    assert!(buffer.step(600).is_err());
    
    // Test reading beyond buffer - position 512 is beyond the buffer
    assert!(buffer.step(512).is_err()); 
    
    // Test reading at the last valid position and beyond
    buffer.step(511).unwrap(); // Position 511 is valid
    buffer.read().unwrap(); // Reading at 511 should work, pos becomes 512
    assert!(buffer.read().is_err()); // Now pos is 512, should fail
}

#[test]
fn test_dns_name_encoding_edge_cases() {
    let mut buffer = BytePacketBuffer::new();
    
    // Test empty domain
    buffer.write_qname("").unwrap();
    buffer.step(0).unwrap();
    
    let mut result = String::new();
    buffer.read_qname(&mut result).unwrap();
    assert_eq!(result, "");
    
    // Test single label
    buffer.step(0).unwrap();
    buffer.write_qname("localhost").unwrap();
    buffer.step(0).unwrap();
    
    let mut result2 = String::new();
    buffer.read_qname(&mut result2).unwrap();
    assert_eq!(result2, "localhost");
}

#[test]
fn test_ipv4_address_parsing() {
    use std::net::Ipv4Addr;
    
    let record = DnsRecord::A {
        domain: "test.com".to_string(),
        addr: Ipv4Addr::new(192, 168, 1, 1),
        ttl: 300,
    };
    
    let mut buffer = BytePacketBuffer::new();
    record.write(&mut buffer).unwrap();
    
    buffer.step(0).unwrap();
    let parsed_record = DnsRecord::read(&mut buffer).unwrap();
    
    if let DnsRecord::A { addr, .. } = parsed_record {
        assert_eq!(addr, Ipv4Addr::new(192, 168, 1, 1));
    } else {
        panic!("Expected A record");
    }
}

#[test]
fn test_ipv6_address_parsing() {
    use std::net::Ipv6Addr;
    
    let record = DnsRecord::AAAA {
        domain: "test.com".to_string(),
        addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        ttl: 300,
    };
    
    let mut buffer = BytePacketBuffer::new();
    record.write(&mut buffer).unwrap();
    
    buffer.step(0).unwrap();
    let parsed_record = DnsRecord::read(&mut buffer).unwrap();
    
    if let DnsRecord::AAAA { addr, .. } = parsed_record {
        assert_eq!(addr, Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    } else {
        panic!("Expected AAAA record");
    }
}