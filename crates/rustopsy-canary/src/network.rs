//! Live outbound-connection monitoring per process (no packet-capture driver
//! or admin rights needed). Uses the Windows TCP table (`GetExtendedTcpTable`)
//! to see which process talks to which remote address, so a canary incident
//! can show where a ransomware process was sending data (e.g. its key).
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::SystemTime;

pub const TOR_PORTS: &[u16] = &[9001, 9030, 9040, 9050, 9051, 9150];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Connection {
    pub pid: u32,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub established: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ObservedConnection {
    pub first_seen: SystemTime,
    pub conn: Connection,
    pub process_name: String,
    pub exe_path: String,
    /// Human-readable reasons this connection looks suspicious (empty = normal).
    pub flags: Vec<&'static str>,
}

/// Snapshot of all TCP connections that have a remote endpoint (IPv4 + IPv6).
#[cfg(windows)]
pub fn tcp_connections() -> Vec<Connection> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const ESTABLISHED: u32 = 5;
    const LISTEN: u32 = 2;

    fn table(af: u32) -> Vec<u8> {
        let mut size = 0u32;
        // SAFETY: first call only queries the required size.
        unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, af, TCP_TABLE_OWNER_PID_ALL, 0) };
        for _ in 0..4 {
            let mut buf = vec![0u8; size as usize + 4096];
            let mut len = buf.len() as u32;
            // SAFETY: buffer is `len` bytes and outlives the call.
            let rc = unsafe { GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut len, 0, af, TCP_TABLE_OWNER_PID_ALL, 0) };
            if rc == 0 { buf.truncate(len as usize); return buf; }
            size = len;
        }
        vec![]
    }
    let port = |p: u32| u16::from_be(p as u16);
    let mut out = vec![];

    let t4 = table(AF_INET);
    if t4.len() >= 4 {
        let n = u32::from_ne_bytes(t4[..4].try_into().unwrap()) as usize;
        let rows = t4.as_ptr().wrapping_add(4).cast::<MIB_TCPROW_OWNER_PID>();
        for i in 0..n {
            if 4 + (i + 1) * std::mem::size_of::<MIB_TCPROW_OWNER_PID>() > t4.len() { break; }
            // SAFETY: bounds checked above; read_unaligned tolerates any alignment.
            let r = unsafe { rows.add(i).read_unaligned() };
            if r.dwState == LISTEN || r.dwRemoteAddr == 0 { continue; }
            out.push(Connection {
                pid: r.dwOwningPid,
                local: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes())), port(r.dwLocalPort)),
                remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes())), port(r.dwRemotePort)),
                established: r.dwState == ESTABLISHED,
            });
        }
    }
    let t6 = table(AF_INET6);
    if t6.len() >= 4 {
        let n = u32::from_ne_bytes(t6[..4].try_into().unwrap()) as usize;
        let rows = t6.as_ptr().wrapping_add(4).cast::<MIB_TCP6ROW_OWNER_PID>();
        for i in 0..n {
            if 4 + (i + 1) * std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>() > t6.len() { break; }
            // SAFETY: bounds checked above.
            let r = unsafe { rows.add(i).read_unaligned() };
            if r.dwState == LISTEN || r.ucRemoteAddr == [0; 16] { continue; }
            out.push(Connection {
                pid: r.dwOwningPid,
                local: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)), port(r.dwLocalPort)),
                remote: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)), port(r.dwRemotePort)),
                established: r.dwState == ESTABLISHED,
            });
        }
    }
    out
}

#[cfg(not(windows))]
pub fn tcp_connections() -> Vec<Connection> { Vec::new() }

/// Remote connections currently owned by `pid` (attached to canary incidents).
pub fn connections_of(pid: u32) -> Vec<Connection> {
    tcp_connections().into_iter().filter(|c| c.pid == pid).collect()
}

fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified(),
        IpAddr::V6(v) => v.is_loopback() || v.is_unspecified() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Heuristic flags for one outbound connection.
pub fn flag_connection(conn: &Connection, exe_path: &str, suspects: &HashSet<u32>) -> Vec<&'static str> {
    let mut f = vec![];
    if suspects.contains(&conn.pid) { f.push("process นี้ถูกจับได้ว่าแตะไฟล์ล่อ/มีพฤติกรรม ransomware"); }
    if TOR_PORTS.contains(&conn.remote.port()) { f.push("พอร์ต Tor"); }
    let exe = exe_path.to_ascii_lowercase().replace('/', "\\");
    if ["\\appdata\\local\\temp\\", "\\downloads\\", "\\users\\public\\", "\\programdata\\", "\\windows\\temp\\"].iter().any(|d| exe.contains(d)) && !is_private(&conn.remote.ip()) {
        f.push("รันจากโฟลเดอร์ชั่วคราว/ดาวน์โหลด แล้วติดต่อออกอินเทอร์เน็ต");
    }
    if !is_private(&conn.remote.ip()) && ![80, 443, 53, 853, 993, 995, 587, 465, 22, 3478, 5228].contains(&conn.remote.port()) && conn.remote.port() < 49152 {
        f.push("พอร์ตไม่ปกติ");
    }
    f
}

/// Polls the TCP table and reports each new outbound connection once.
pub struct NetworkMonitor {
    seen: HashSet<Connection>,
    sys: sysinfo::System,
    pub suspects: HashSet<u32>,
}

impl Default for NetworkMonitor {
    fn default() -> Self { Self::new() }
}

impl NetworkMonitor {
    /// Starts with the connections that already exist marked as seen, so only
    /// connections opened after monitoring began are reported.
    pub fn new() -> Self {
        Self { seen: tcp_connections().into_iter().collect(), sys: sysinfo::System::new(), suspects: HashSet::new() }
    }

    pub fn poll(&mut self) -> Vec<ObservedConnection> {
        let current = tcp_connections();
        // New connections to the internet, or any new connection by a suspect process.
        let fresh: Vec<Connection> = current
            .iter()
            .filter(|c| !self.seen.contains(*c) && (!is_private(&c.remote.ip()) || self.suspects.contains(&c.pid)))
            .cloned()
            .collect();
        self.seen = current.into_iter().collect();
        if fresh.is_empty() { return vec![]; }
        self.sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let now = SystemTime::now();
        fresh.into_iter().map(|conn| {
            let (name, exe) = self.sys.process(sysinfo::Pid::from_u32(conn.pid)).map_or_else(
                || ("?".to_string(), String::new()),
                |p| (p.name().to_string_lossy().into_owned(), p.exe().map(|e| e.display().to_string()).unwrap_or_default()),
            );
            let flags = flag_connection(&conn, &exe, &self.suspects);
            ObservedConnection { first_seen: now, conn, process_name: name, exe_path: exe, flags }
        }).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(pid: u32, remote: &str) -> Connection {
        Connection { pid, local: "192.168.1.5:50000".parse().unwrap(), remote: remote.parse().unwrap(), established: true }
    }

    #[test]
    fn flags_tor_temp_exe_suspects_and_odd_ports() {
        let none = HashSet::new();
        assert!(flag_connection(&conn(1, "93.184.216.34:443"), r"C:\Program Files\App\app.exe", &none).is_empty());
        assert!(flag_connection(&conn(1, "93.184.216.34:9001"), "", &none).contains(&"พอร์ต Tor"));
        assert_eq!(flag_connection(&conn(1, "93.184.216.34:443"), r"C:\Users\x\AppData\Local\Temp\a.exe", &none).len(), 1);
        assert!(flag_connection(&conn(1, "10.0.0.2:4444"), "", &none).is_empty()); // LAN, not flagged as odd
        assert!(flag_connection(&conn(1, "93.184.216.34:4444"), "", &none).contains(&"พอร์ตไม่ปกติ"));
        let s: HashSet<u32> = [7].into();
        assert_eq!(flag_connection(&conn(7, "93.184.216.34:443"), "", &s).len(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn sees_own_loopback_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = std::net::TcpStream::connect(addr).unwrap();
        let _server = listener.accept().unwrap();
        let mine = connections_of(std::process::id());
        assert!(mine.iter().any(|c| c.remote == addr && c.established), "{mine:?}");
    }
}
