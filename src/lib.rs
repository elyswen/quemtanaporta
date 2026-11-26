use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Tcp4,
    Tcp6,
    Udp4,
    Udp6,
}
impl Kind {
    pub const ALL: [Self; 4] = [Self::Tcp4, Self::Tcp6, Self::Udp4, Self::Udp6];
    pub fn tcp(self) -> bool {
        matches!(self, Self::Tcp4 | Self::Tcp6)
    }
    pub fn v6(self) -> bool {
        matches!(self, Self::Tcp6 | Self::Udp6)
    }
    pub fn protocol(self) -> &'static str {
        if self.tcp() {
            "TCP"
        } else {
            "UDP"
        }
    }
    fn row_len(self) -> usize {
        match self {
            Self::Tcp4 => 24,
            Self::Tcp6 => 56,
            Self::Udp4 => 12,
            Self::Udp6 => 28,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub kind: Kind,
    pub local: SocketAddr,
    pub pid: u32,
    pub remote: Option<SocketAddr>,
    pub state: u32,
}
impl Endpoint {
    pub fn listener(self) -> bool {
        !self.kind.tcp() || self.state == 2
    }
    pub fn state_name(self) -> &'static str {
        if !self.kind.tcp() {
            return "Vinculado";
        }
        match self.state {
            1 => "Fechado",
            2 => "Escutando",
            3 => "SYN enviado",
            4 => "SYN recebido",
            5 => "Conectado",
            6 => "FIN 1",
            7 => "FIN 2",
            8 => "Aguardando fechar",
            9 => "Fechando",
            10 => "Último ACK",
            11 => "TIME_WAIT",
            12 => "Encerrando",
            _ => "Desconhecido",
        }
    }
}

// Native tables begin with a DWORD count, then 4-byte-aligned rows. Only
// IPv4/IPv6 bytes, scope IDs and TCP/UDP ports are in network byte order.
pub fn parse_table(kind: Kind, data: &[u8]) -> Result<Vec<Endpoint>, &'static str> {
    let count = u32::from_le_bytes(
        data.get(..4)
            .ok_or("Tabela incompleta")?
            .try_into()
            .unwrap(),
    ) as usize;
    let len = kind.row_len();
    let end = count
        .checked_mul(len)
        .and_then(|v| v.checked_add(4))
        .ok_or("Tabela grande demais")?;
    let data = data.get(4..end).ok_or("Tabela truncada")?;
    Ok(data
        .chunks_exact(len)
        .map(|r| {
            let word = |i| u32::from_le_bytes(r[i..i + 4].try_into().unwrap());
            let port = |i| u16::from_be_bytes(r[i..i + 2].try_into().unwrap());
            let v4 = |ip, p| {
                SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(word(ip).to_le_bytes()),
                    port(p),
                ))
            };
            let v6 = |ip, scope, p| {
                SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(<[u8; 16]>::try_from(&r[ip..ip + 16]).unwrap()),
                    port(p),
                    0,
                    u32::from_be(word(scope)),
                ))
            };
            let (local, other, pid, state) = match kind {
                Kind::Tcp4 => (v4(4, 8), Some(v4(12, 16)), word(20), word(0)),
                Kind::Tcp6 => (v6(0, 16, 20), Some(v6(24, 40, 44)), word(52), word(48)),
                Kind::Udp4 => (v4(0, 4), None, word(8), 0),
                Kind::Udp6 => (v6(0, 16, 20), None, word(24), 0),
            };
            Endpoint {
                kind,
                local,
                pid,
                remote: if state == 2 { None } else { other },
                state,
            }
        })
        .collect())
}

pub fn matches(e: Endpoint, name: &str, path: &str, search: &str) -> bool {
    let q = search.trim().to_lowercase();
    if q.is_empty() {
        return true;
    }
    if let Some(v) = q.strip_prefix(':') {
        return v.parse::<u16>() == Ok(e.local.port());
    }
    if let Some(v) = q.strip_prefix("pid:") {
        return v.trim().parse::<u32>() == Ok(e.pid);
    }
    name.to_lowercase().contains(&q)
        || path.to_lowercase().contains(&q)
        || e.local.to_string().contains(&q)
        || e.pid.to_string() == q
        || e.kind.protocol().eq_ignore_ascii_case(&q)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tcp4_and_port_filter() {
        let data = [
            1, 0, 0, 0, 2, 0, 0, 0, 127, 0, 0, 1, 0x0b, 0xb8, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0,
            21, 0, 0, 0,
        ];
        let e = parse_table(Kind::Tcp4, &data).unwrap()[0];
        assert_eq!(e.local.to_string(), "127.0.0.1:3000");
        assert_eq!(e.pid, 21);
        assert!(e.listener());
        assert_eq!(e.remote, None);
        assert!(matches(e, "Node.EXE", "", "node"));
        assert!(matches(e, "", "", ":3000"));
        assert!(!matches(e, "", "", ":30"));
        assert!(matches(e, "", "", "pid:21"));
        assert!(!matches(e, "", "", "pid:20"));
        assert!(parse_table(Kind::Tcp4, &data[..27]).is_err());
    }
    #[test]
    fn ipv6_udp_and_bounds() {
        let mut data = vec![0u8; 32];
        data[0] = 1;
        data[4] = 0xfe;
        data[5] = 0x80;
        data[19] = 1;
        data[20..24].copy_from_slice(&7u32.to_be_bytes());
        data[24..26].copy_from_slice(&5353u16.to_be_bytes());
        data[28] = 9;
        let e = parse_table(Kind::Udp6, &data).unwrap()[0];
        assert_eq!(e.local.to_string(), "[fe80::1%7]:5353");
        assert_eq!(e.pid, 9);
        assert!(parse_table(Kind::Tcp6, &[255, 255, 255, 255]).is_err());
        assert_eq!(parse_table(Kind::Udp4, &[0, 0, 0, 0]).unwrap(), vec![]);
    }
    #[test]
    fn tcp6_remote_and_udp4() {
        let mut tcp = vec![0; 60];
        tcp[0] = 1;
        tcp[19] = 1;
        tcp[43] = 2;
        tcp[24..26].copy_from_slice(&8080u16.to_be_bytes());
        tcp[48..50].copy_from_slice(&41230u16.to_be_bytes());
        tcp[52] = 5;
        tcp[56] = 29;
        let e = parse_table(Kind::Tcp6, &tcp).unwrap()[0];
        assert_eq!(e.local.to_string(), "[::1]:8080");
        assert_eq!(e.remote.unwrap().to_string(), "[::2]:41230");
        assert!(!e.listener());
        let udp = [1, 0, 0, 0, 0, 0, 0, 0, 0x13, 0x89, 0, 0, 2, 0, 0, 0];
        assert_eq!(
            parse_table(Kind::Udp4, &udp).unwrap()[0].local.to_string(),
            "0.0.0.0:5001"
        );
    }
}
