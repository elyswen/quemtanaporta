use quem_ta_na_porta::{parse_table, Endpoint, Kind};
use std::{collections::HashMap, ffi::c_void, mem::zeroed, path::Path, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    Security::{EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER},
    System::{
        RemoteDesktop::ProcessIdToSessionId, SystemInformation::GetSystemWindowsDirectoryW,
        Threading::*,
    },
};

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}
fn handle(h: HANDLE) -> Option<Handle> {
    if h.is_null() {
        None
    } else {
        Some(Handle(h))
    }
}

#[derive(Clone, Default)]
pub struct Process {
    pub path: String,
    pub name: String,
    pub created: Option<u64>,
}
fn identity(h: HANDLE) -> Option<u64> {
    unsafe {
        let mut t: [FILETIME; 4] = zeroed();
        if GetProcessTimes(h, &mut t[0], &mut t[1], &mut t[2], &mut t[3]) == 0 {
            return None;
        }
        Some((u64::from(t[0].dwHighDateTime) << 32) | u64::from(t[0].dwLowDateTime))
    }
}
fn image(h: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 32768];
    let mut n = buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) } == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..n as usize]))
}
fn process(pid: u32) -> Process {
    let Some(h) = handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) }) else {
        return Process::default();
    };
    let path = image(h.0).unwrap_or_default();
    let name = Path::new(&path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Process {
        path,
        name,
        created: identity(h.0),
    }
}
fn table(kind: Kind) -> Result<Vec<Endpoint>, String> {
    let call = |buf: *mut c_void, n: &mut u32| {
        let af = u32::from(if kind.v6() { AF_INET6 } else { AF_INET });
        unsafe {
            if kind.tcp() {
                GetExtendedTcpTable(buf, n, 0, af, TCP_TABLE_OWNER_PID_ALL, 0)
            } else {
                GetExtendedUdpTable(buf, n, 0, af, UDP_TABLE_OWNER_PID, 0)
            }
        }
    };
    let mut n = 0u32;
    let mut code = call(null_mut(), &mut n);
    for _ in 0..5 {
        if n < 4 || n > 32 * 1024 * 1024 {
            return Err(format!("{}: tabela indisponível ({code})", kind.protocol()));
        }
        if code != ERROR_INSUFFICIENT_BUFFER && code != 0 {
            return Err(format!("{}: erro {code}", kind.protocol()));
        }
        let mut buf = vec![0u32; (n as usize + 3) / 4]; // native DWORD alignment
        code = call(buf.as_mut_ptr().cast(), &mut n);
        if code == 0 {
            let len = buf.len() * 4;
            // All bytes are initialized by the vector, even when table rows leave padding.
            let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) };
            return parse_table(kind, bytes).map_err(str::to_owned);
        }
    }
    Err(format!(
        "{}: tabela mudou rápido demais ({code})",
        kind.protocol()
    ))
}
pub type Snapshot = (Vec<Endpoint>, HashMap<u32, Process>, Vec<String>);
pub fn snapshot() -> Snapshot {
    let mut entries = vec![];
    let mut warnings = vec![];
    for k in Kind::ALL {
        match table(k) {
            Ok(list) => entries.extend(list),
            Err(e) => warnings.push(e),
        }
    }
    entries.sort_unstable_by_key(|r| (r.local.port(), !r.kind.tcp(), r.local, r.pid));
    entries.dedup();
    let mut owners = HashMap::new();
    for row in &entries {
        owners.entry(row.pid).or_insert_with(|| process(row.pid));
    }
    (entries, owners, warnings)
}

fn token_user(process: HANDLE) -> Option<Vec<usize>> {
    let mut raw = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
        return None;
    }
    let h = handle(raw)?;
    let mut n = 0u32;
    unsafe { GetTokenInformation(h.0, TokenUser, null_mut(), 0, &mut n) };
    if (n as usize) < std::mem::size_of::<TOKEN_USER>() || n > 64 * 1024 {
        return None;
    }
    let mut buf = vec![
        0usize;
        (n as usize + std::mem::size_of::<usize>() - 1)
            / std::mem::size_of::<usize>()
    ];
    if unsafe { GetTokenInformation(h.0, TokenUser, buf.as_mut_ptr().cast(), n, &mut n) } == 0 {
        return None;
    }
    Some(buf)
}
pub fn terminate(row: Endpoint, expected: &Process) -> Result<(), String> {
    let pid = row.pid;
    let created = expected
        .created
        .ok_or("Não consegui verificar a identidade do processo.")?;
    if pid <= 4 || pid == std::process::id() || expected.path.is_empty() {
        return Err("Este processo não pode ser encerrado pelo app.".into());
    }
    let h = handle(unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
            0,
            pid,
        )
    })
    .ok_or("Acesso negado ou processo já encerrado.")?;
    let path = image(h.0).ok_or("Não consegui verificar o caminho desse processo.")?;
    if identity(h.0) != Some(created) || !path.eq_ignore_ascii_case(&expected.path) {
        return Err("O processo mudou. Atualize a lista e confira novamente.".into());
    }
    let mut windows = [0u16; 32768];
    let n =
        unsafe { GetSystemWindowsDirectoryW(windows.as_mut_ptr(), windows.len() as u32) } as usize;
    if n == 0 || n >= windows.len() {
        return Err("Não consegui identificar a pasta do Windows.".into());
    }
    let canonical = std::fs::canonicalize(&path)
        .map_err(|_| "Não consegui verificar o arquivo do programa.")?;
    let system = std::fs::canonicalize(String::from_utf16_lossy(&windows[..n]))
        .map_err(|_| "Não consegui verificar a pasta do Windows.")?;
    let canonical = canonical.to_string_lossy().to_lowercase();
    let system = system.to_string_lossy().to_lowercase();
    if canonical == system || canonical.starts_with(&(system + "\\")) {
        return Err("Programas da pasta do Windows não podem ser encerrados por aqui.".into());
    }
    let (mut own_session, mut other_session, mut critical) = (0, 0, 0);
    unsafe {
        if IsProcessCritical(h.0, &mut critical) == 0
            || critical != 0
            || ProcessIdToSessionId(std::process::id(), &mut own_session) == 0
            || ProcessIdToSessionId(pid, &mut other_session) == 0
            || own_session != other_session
            || own_session == 0
        {
            return Err("Este pode ser um processo crítico ou de outra sessão.".into());
        }
        let own =
            token_user(GetCurrentProcess()).ok_or("Não consegui confirmar o usuário do app.")?;
        let other = token_user(h.0).ok_or("Não consegui confirmar o usuário do processo.")?;
        let a = (*own.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let b = (*other.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        if a.is_null() || b.is_null() || EqualSid(a, b) == 0 {
            return Err("Só é possível encerrar processos do seu próprio usuário.".into());
        }
    }
    if !table(row.kind)?.contains(&row) {
        return Err("A porta mudou desde a seleção. Atualize e confira novamente.".into());
    }
    if unsafe { TerminateProcess(h.0, 1) } == 0 {
        return Err("O Windows não permitiu encerrar esse processo.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};

    #[test]
    fn real_loopback_maps_to_self_without_terminating() {
        let tcp = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let tcp_addr = tcp.local_addr().unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let pid = std::process::id();
        let (rows, owners, errors) = snapshot();
        assert!(errors.is_empty(), "{errors:?}");
        let e = rows
            .iter()
            .find(|e| e.local == tcp_addr && e.pid == pid && e.kind == Kind::Tcp4 && e.listener())
            .unwrap();
        assert!(rows
            .iter()
            .any(|e| e.local == udp_addr && e.pid == pid && e.kind == Kind::Udp4));
        let process = &owners[&pid];
        assert!(!process.path.is_empty());
        assert!(process.created.is_some());
        assert!(terminate(*e, process).is_err());
    }
}
