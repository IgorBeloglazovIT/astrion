




#[cfg(not(windows))]
use msp_audit_core::checks::{all_checks, CheckCategory};


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalCheck {

    pub check_id: String,

    pub status: LocalCheckStatus,

    pub explanation: String,
}


#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SoftwareEntry {

    pub name: String,

    pub version: Option<String>,

    pub publisher: Option<String>,

    pub install_date: Option<String>,

    pub registry_view: String,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalCheckStatus {

    Passed,

    Finding,

    Unavailable,
}


pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

impl SingleInstanceGuard {



    pub fn acquire() -> Result<Option<Self>, String> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{
                CloseHandle, GetLastError, SetLastError, ERROR_ALREADY_EXISTS,
            };
            use windows_sys::Win32::System::Threading::CreateMutexW;


            let name: Vec<u16> = "Local\\MSPAudit.SingleInstance"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            unsafe { SetLastError(0) };
            let handle = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
            if handle.is_null() {
                return Err("Не удалось создать single-instance mutex.".to_owned());
            }
            if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return Ok(None);
            }
            Ok(Some(Self { handle }))
        }
        #[cfg(not(windows))]
        {
            Ok(Some(Self {}))
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Threading::ReleaseMutex;

            let _ = ReleaseMutex(self.handle);
            let _ = CloseHandle(self.handle);
        }
    }
}





pub fn audit_local_host() -> Vec<LocalCheck> {
    #[cfg(windows)]
    {
        audit_windows_registry()
    }
    #[cfg(not(windows))]
    {
        all_checks()
            .iter()
            .filter(|check| check.category == CheckCategory::Windows)
            .map(|check| LocalCheck {
                check_id: check.id.to_owned(),
                status: LocalCheckStatus::Unavailable,
                explanation: "Проверка поддерживается только в Windows.".to_owned(),
            })
            .collect()
    }
}





pub fn installed_software() -> Vec<SoftwareEntry> {
    #[cfg(windows)]
    {
        collect_installed_software()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[cfg(windows)]
fn collect_installed_software() -> Vec<SoftwareEntry> {
    use std::collections::BTreeSet;

    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
    use winreg::RegKey;

    const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut entries = BTreeSet::new();
    collect_uninstall_view(
        &machine,
        UNINSTALL,
        KEY_READ | KEY_WOW64_64KEY,
        "64-bit",
        &mut entries,
    );
    collect_uninstall_view(
        &machine,
        UNINSTALL,
        KEY_READ | KEY_WOW64_32KEY,
        "32-bit",
        &mut entries,
    );
    entries.into_iter().collect()
}

#[cfg(windows)]
fn collect_uninstall_view(
    machine: &winreg::RegKey,
    path: &str,
    flags: u32,
    view: &str,
    entries: &mut std::collections::BTreeSet<SoftwareEntry>,
) {
    let Ok(uninstall_key) = machine.open_subkey_with_flags(path, flags) else {
        return;
    };
    for subkey_name in uninstall_key.enum_keys().take(10_000).flatten() {
        let Ok(subkey) = uninstall_key.open_subkey_with_flags(subkey_name, flags) else {
            continue;
        };
        let system_component = subkey.get_value::<u32, _>("SystemComponent").unwrap_or(0) != 0;
        if system_component {
            continue;
        }
        let Some(name) = read_registry_string(&subkey, "DisplayName") else {
            continue;
        };
        entries.insert(SoftwareEntry {
            name,
            version: read_registry_string(&subkey, "DisplayVersion"),
            publisher: read_registry_string(&subkey, "Publisher"),
            install_date: read_registry_string(&subkey, "InstallDate"),
            registry_view: view.to_owned(),
        });
    }
}

#[cfg(windows)]
fn read_registry_string(key: &winreg::RegKey, name: &str) -> Option<String> {
    key.get_value::<String, _>(name)
        .ok()
        .map(|value| value.trim().chars().take(512).collect::<String>())
        .filter(|value| !value.is_empty())
}

#[cfg(windows)]
fn audit_windows_registry() -> Vec<LocalCheck> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    use winreg::RegKey;

    const UAC: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    const RDP: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
    const RDP_TCP: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
    const SMB: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
    const SECURE_BOOT: &str = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State";

    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let flags = KEY_READ | KEY_WOW64_64KEY;
    let mut results = Vec::with_capacity(12);

    let enable_lua = read_dword(&machine, UAC, "EnableLUA", flags);
    results.push(result_from_bool(
        "WIN-UAC-OFF",
        enable_lua.map(|value| value == 0),
        "UAC отключён.",
        "UAC включён.",
    ));

    let firewall_status = powershell_check(
        "Get-NetFirewallProfile | Where-Object {$_.Enabled -eq $false} | Measure-Object | Select-Object -ExpandProperty Count",
        |stdout| stdout.trim() != "0",
    );
    results.push(result_from_bool(
        "WIN-FIREWALL-OFF",
        firewall_status,
        "Один или несколько профилей Windows Firewall выключены.",
        "Все доступные профили Windows Firewall включены.",
    ));

    let rdp_disabled = read_dword(&machine, RDP, "fDenyTSConnections", flags);
    let nla = read_dword(&machine, RDP_TCP, "UserAuthentication", flags);
    let rdp_nla = match (rdp_disabled, nla) {
        (Some(disabled), _) if disabled != 0 => Some(false),
        (Some(_), Some(nla_enabled)) => Some(nla_enabled == 0),
        _ => None,
    };
    results.push(result_from_bool(
        "WIN-RDP-NLA",
        rdp_nla,
        "RDP разрешён без Network Level Authentication.",
        "RDP отключён или NLA включён.",
    ));

    let smb1 = read_dword(&machine, SMB, "SMB1", flags);
    results.push(result_from_bool(
        "WIN-SMB1",
        smb1.map(|value| value != 0),
        "В реестре SMBv1 включён.",
        "SMBv1 выключен.",
    ));

    let secure_boot = read_dword(&machine, SECURE_BOOT, "UEFISecureBootEnabled", flags);
    results.push(result_from_bool(
        "WIN-SECUREBOOT-OFF",
        secure_boot.map(|value| value == 0),
        "Secure Boot выключен.",
        "Secure Boot включён.",
    ));

    let defender = powershell_check("(Get-MpComputerStatus).AntivirusEnabled", |stdout| {
        stdout.trim().eq_ignore_ascii_case("true")
    });
    results.push(result_from_bool(
        "WIN-DEFENDER-OFF",
        defender.map(|enabled| !enabled),
        "Microsoft Defender выключен.",
        "Microsoft Defender включён.",
    ));

    let bitlocker = powershell_check(
        "(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus",
        |stdout| stdout.trim() == "1",
    );
    results.push(result_from_bool(
        "WIN-BITLOCKER-OFF",
        bitlocker.map(|protected| !protected),
        "Для системного диска защита BitLocker не подтверждена.",
        "Защита BitLocker системного диска включена.",
    ));

    let local_admins = powershell_output(
        "$sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544'); \
         $members = @(Get-LocalGroupMember -SID $sid -ErrorAction Stop); \
         Write-Output $members.Count",
    )
    .and_then(|stdout| stdout.trim().parse::<usize>().ok())
    .map(|count| count > 2);
    results.push(result_from_bool(
        "WIN-LOCAL-ADMINS",
        local_admins,
        "В группе BUILTIN\\Administrators больше двух прямых записей участников.",
        "В группе BUILTIN\\Administrators не более двух прямых записей участников.",
    ));

    let guest_enabled = powershell_output(
        "$guest = @(Get-LocalUser -ErrorAction Stop | \
         Where-Object { $_.SID.Value -match '-501$' }); \
         if ($guest.Count -ne 1) { exit 2 }; \
         $guest[0].Enabled.ToString().ToLowerInvariant()",
    )
    .and_then(|stdout| match stdout.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    });
    results.push(result_from_bool(
        "WIN-GUEST-ON",
        guest_enabled,
        "Встроенная локальная учётная запись Guest включена.",
        "Встроенная локальная учётная запись Guest отключена.",
    ));



    for check_id in [
        "WIN-PASSWORD-POLICY",
        "WIN-UPDATES-MISSING",
        "WIN-SOFTWARE-CVE",
    ] {
        results.push(LocalCheck {
            check_id: check_id.to_owned(),
            status: LocalCheckStatus::Unavailable,
            explanation: "Для этой проверки локальный источник данных ещё не подключён.".to_owned(),
        });
    }

    results
}

#[cfg(windows)]
fn read_dword(machine: &winreg::RegKey, path: &str, name: &str, flags: u32) -> Option<u32> {
    machine
        .open_subkey_with_flags(path, flags)
        .ok()
        .and_then(|key| key.get_value::<u32, _>(name).ok())
}

#[cfg(windows)]
fn powershell_check(command: &str, predicate: impl FnOnce(&str) -> bool) -> Option<bool> {
    let stdout = powershell_output(command)?;
    Some(predicate(&stdout))
}

#[cfg(windows)]
fn powershell_output(command: &str) -> Option<String> {
    use std::process::Command;

    let output = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            command,
        ])
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.len() > 16 * 1024 {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

#[cfg(windows)]
fn result_from_bool(
    check_id: &str,
    finding: Option<bool>,
    finding_message: &str,
    passed_message: &str,
) -> LocalCheck {
    match finding {
        Some(true) => LocalCheck {
            check_id: check_id.to_owned(),
            status: LocalCheckStatus::Finding,
            explanation: finding_message.to_owned(),
        },
        Some(false) => LocalCheck {
            check_id: check_id.to_owned(),
            status: LocalCheckStatus::Passed,
            explanation: passed_message.to_owned(),
        },
        None => LocalCheck {
            check_id: check_id.to_owned(),
            status: LocalCheckStatus::Unavailable,
            explanation: "Не удалось прочитать локальный источник данных.".to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{audit_local_host, LocalCheckStatus};

    #[test]
    fn local_audit_returns_all_windows_checks() {
        let results = audit_local_host();
        assert_eq!(results.len(), 12);
        assert!(results.iter().any(|result| {
            result.check_id == "WIN-UPDATES-MISSING"
                && result.status == LocalCheckStatus::Unavailable
        }));
    }
}
