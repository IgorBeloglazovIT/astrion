use serde::{Deserialize, Serialize};


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckCategory {

    External,

    Windows,
}


#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CheckDefinition {

    pub id: &'static str,

    pub category: CheckCategory,

    pub title: &'static str,

    pub base_severity: Option<f32>,

    pub remediation: &'static str,
}

const CHECKS: [CheckDefinition; 56] = [
    CheckDefinition {
        id: "EXT-DNS-SPF",
        category: CheckCategory::External,
        title: "SPF отсутствует или содержит +all",
        base_severity: Some(5.0),
        remediation: "Опубликовать SPF с минимальным набором источников и завершающим -all; соблюдать лимит DNS lookup.",
    },
    CheckDefinition {
        id: "EXT-DNS-DKIM",
        category: CheckCategory::External,
        title: "DKIM не обнаружен",
        base_severity: Some(4.0),
        remediation: "Включить DKIM-подпись исходящей почты и опубликовать публичный ключ не менее 2048 бит.",
    },
    CheckDefinition {
        id: "EXT-DNS-DMARC",
        category: CheckCategory::External,
        title: "DMARC отсутствует",
        base_severity: Some(5.0),
        remediation: "Опубликовать DMARC, начать с мониторинга и перейти к p=quarantine/reject после анализа отчётов.",
    },
    CheckDefinition {
        id: "EXT-TLS-EXPIRED",
        category: CheckCategory::External,
        title: "TLS-сертификат истёк",
        base_severity: Some(7.0),
        remediation: "Заменить сертификат и настроить своевременное автоматическое продление.",
    },
    CheckDefinition {
        id: "EXT-TLS-SELFSIGNED",
        category: CheckCategory::External,
        title: "TLS-сертификат самоподписан",
        base_severity: Some(6.0),
        remediation: "Использовать сертификат доверенного удостоверяющего центра.",
    },
    CheckDefinition {
        id: "EXT-TLS-WEAK",
        category: CheckCategory::External,
        title: "Используется устаревший TLS или слабый шифр",
        base_severity: Some(6.0),
        remediation: "Отключить TLS 1.0/1.1 и слабые наборы шифров; оставить современные конфигурации.",
    },
    CheckDefinition {
        id: "EXT-HDR-HSTS",
        category: CheckCategory::External,
        title: "Заголовок HSTS отсутствует",
        base_severity: Some(3.0),
        remediation: "Добавить Strict-Transport-Security с подходящим max-age после проверки HTTPS на всех поддоменах.",
    },
    CheckDefinition {
        id: "EXT-HDR-CSP",
        category: CheckCategory::External,
        title: "Content Security Policy отсутствует",
        base_severity: Some(2.5),
        remediation: "Настроить CSP в report-only, проанализировать нарушения и затем включить политику.",
    },
    CheckDefinition {
        id: "EXT-HDR-XFO",
        category: CheckCategory::External,
        title: "Защита от встраивания страницы отсутствует",
        base_severity: Some(2.5),
        remediation: "Настроить X-Frame-Options или CSP frame-ancestors с учётом легитимных встраиваний.",
    },
    CheckDefinition {
        id: "EXT-HDR-REFERER",
        category: CheckCategory::External,
        title: "Referrer-Policy отсутствует или слишком нестрогое",
        base_severity: Some(4.0),
        remediation: "Установить Referrer-Policy (no-referrer или strict-origin); не использовать origin без ограничений.",
    },
    CheckDefinition {
        id: "EXT-HDR-COOP",
        category: CheckCategory::External,
        title: "Cross-Origin-Opener-Policy не задан ограничивающе",
        base_severity: Some(5.0),
        remediation: "Установить Cross-Origin-Opener-Policy same-origin для окон и фреймов сайта.",
    },
    CheckDefinition {
        id: "EXT-HDR-PERM",
        category: CheckCategory::External,
        title: "Permissions-Policy отсутствует или слишком нестрогое",
        base_severity: Some(2.5),
        remediation: "Установить Permissions-Policy с пустым allowlist для неиспользуемых permissions.",
    },
    CheckDefinition {
        id: "EXT-TLS-NBF",
        category: CheckCategory::External,
        title: "Сертификат ещё не в валидном окне",
        base_severity: Some(7.0),
        remediation: "Дождаться корректного notBefore или обновить сертификат и цепочку сертификатов.",
    },
    CheckDefinition {
        id: "EXT-PORT-RDP",
        category: CheckCategory::External,
        title: "RDP доступен на проверяемом хосте",
        base_severity: Some(8.0),
        remediation: "Ограничить доступ VPN/allowlist и включить NLA; не публиковать RDP напрямую в интернет.",
    },
    CheckDefinition {
        id: "EXT-PORT-SMB",
        category: CheckCategory::External,
        title: "SMB доступен на проверяемом хосте",
        base_severity: Some(8.0),
        remediation: "Блокировать входящий SMB на внешнем периметре и ограничить его внутренними сегментами.",
    },
    CheckDefinition {
        id: "EXT-PORT-DB",
        category: CheckCategory::External,
        title: "Сервис базы данных доступен на проверяемом хосте",
        base_severity: Some(8.0),
        remediation: "Ограничить интерфейс прослушивания и доступ межсетевым экраном; не публиковать БД в интернет.",
    },
    CheckDefinition {
        id: "EXT-ADMIN-PANEL",
        category: CheckCategory::External,
        title: "Обнаружен путь административной панели",
        base_severity: Some(6.0),
        remediation: "Ограничить доступ к панели, использовать MFA и закрыть неиспользуемые административные интерфейсы.",
    },
    CheckDefinition {
        id: "EXT-DIR-LISTING",
        category: CheckCategory::External,
        title: "Обнаружен листинг каталога",
        base_severity: Some(5.0),
        remediation: "Отключить автоматический листинг и проверить, что каталог не содержит чувствительных файлов.",
    },
    CheckDefinition {
        id: "EXT-CVE-KEV",
        category: CheckCategory::External,
        title: "Продукт сопоставлен с уязвимостью CISA KEV",
        base_severity: None,
        remediation: "Приоритетно установить исправление или компенсирующие меры; подтвердить версию продукта.",
    },
    CheckDefinition {
        id: "EXT-CVE-EPSS",
        category: CheckCategory::External,
        title: "Продукт сопоставлен с CVE с повышенным EPSS",
        base_severity: None,
        remediation: "Проверить применимость CVE к точной версии и приоритизировать исправление по CVSS/EPSS.",
    },
    CheckDefinition {
        id: "EXT-SOFTWARE-OUTDATED",
        category: CheckCategory::External,
        title: "Серверное ПО устарело и уязвимо",
        base_severity: None,
        remediation: "Обновить серверное ПО до версии, закрывающей известные CVE, и подтвердить версию продукта.",
    },
    CheckDefinition {
        id: "EXT-S3-PUBLIC",
        category: CheckCategory::External,
        title: "Публичный доступ к bucket подтверждён",
        base_severity: Some(8.0),
        remediation: "Проверить политику доступа и убрать публичные разрешения, если они не требуются.",
    },
    CheckDefinition {
        id: "EXT-SUBDOMAIN-TAKEOVER",
        category: CheckCategory::External,
        title: "Обнаружена потенциально устаревшая CNAME-запись",
        base_severity: Some(9.0),
        remediation: "Проверить владение целевым сервисом и удалить неиспользуемую DNS-запись; не пытаться захватывать ресурс.",
    },
    CheckDefinition {
        id: "EXT-IDOR",
        category: CheckCategory::External,
        title: "Горизонтальный доступ (IDOR/BOLA) не защищён",
        base_severity: Some(8.0),
        remediation: "Проверять ownership/tenant на сервере; идентификаторы ресурса не должны открывать данные других пользователей.",
    },
    CheckDefinition {
        id: "EXT-FORCED-BROWSE",
        category: CheckCategory::External,
        title: "Административные функции доступны без проверки привилегий",
        base_severity: Some(6.0),
        remediation: "У закрытых функций не должно быть публичных путей; forced browsing ограничивать явным allowlist'ом.",
    },
    CheckDefinition {
        id: "EXT-FN-ACCESS",
        category: CheckCategory::External,
        title: "Внутренняя функция доступна без проверки прав",
        base_severity: Some(7.0),
        remediation: "Разделять internal API и интерфейсы проверки прав; внутренние методы не должны вызываться без авторизации.",
    },
    CheckDefinition {
        id: "EXT-PORT-OPEN",
        category: CheckCategory::External,
        title: "Открытый порт",
        base_severity: Some(8.0),
        remediation: "Закрыть неиспользуемые порты и ограничить сетевой доступ по firewall.",
    },
    CheckDefinition {
        id: "EXT-MGMT-OPEN",
        category: CheckCategory::External,
        title: "Управляющий интерфейс доступен по сети",
        base_severity: Some(8.0),
        remediation: "Ограничить управляющие интерфейсы (SSH/Telnet/VNC/WinRM) allowlist и VPN; отключить Telnet.",
    },
    CheckDefinition {
        id: "EXT-WEB-SQLI",
        category: CheckCategory::External,
        title: "Error-based SQL-инъекция подозрительна",
        base_severity: Some(7.0),
        remediation: "Проверить SQL-обработку параметров и перейти на параметризованные запросы; сигнатуры ошибок БД не должны попадать в ответы.",
    },
    CheckDefinition {
        id: "EXT-WEB-XSS-REFLECT",
        category: CheckCategory::External,
        title: "Значение параметра отражается без экранирования",
        base_severity: Some(5.0),
        remediation: "Экранировать отражаемые значения и добавить CSP; не вставлять пользовательский ввод в HTML без обработки.",
    },
    CheckDefinition {
        id: "EXT-WEB-EXPOSED-FILES",
        category: CheckCategory::External,
        title: "Открыты служебные или backup-файлы",
        base_severity: Some(7.0),
        remediation: "Удалить .git/.env/backup из публичного доступа и закрыть листинг конфигураций.",
    },
    CheckDefinition {
        id: "EXT-WEB-DEFAULT-CREDS",
        category: CheckCategory::External,
        title: "Вход с дефолтными учётными данными",
        base_severity: Some(9.0),
        remediation: "Сменить дефолтные пароли, отключить unused-аккаунты и включить блокировку после неудачных попыток.",
    },
    CheckDefinition {
        id: "EXT-TLS-CHAIN",
        category: CheckCategory::External,
        title: "Цепочка TLS-сертификатов неполна или разорвана",
        base_severity: Some(5.0),
        remediation: "Установить промежуточные сертификаты; цепочка должна завершаться доверенным корнем.",
    },
    CheckDefinition {
        id: "EXT-TLS-LEGACY",
        category: CheckCategory::External,
        title: "Порт принимает устаревший TLS или слабый шифр",
        base_severity: Some(6.0),
        remediation: "Отключить TLS 1.0/1.1 и шифры RC4/3DES на всех слушающих портах.",
    },
    CheckDefinition {
        id: "EXT-TLS-REVOKED",
        category: CheckCategory::External,
        title: "Сертификат отозван или CRL недоступен",
        base_severity: Some(7.0),
        remediation: "Перевыпустить сертификат; проверить доступность CRL distribution points.",
    },
    CheckDefinition {
        id: "EXT-TLS-CT",
        category: CheckCategory::External,
        title: "В сертификате нет SCT (Certificate Transparency)",
        base_severity: Some(3.0),
        remediation: "Выпускать сертификаты через CA с CT-логированием (embedded SCT).",
    },
    CheckDefinition {
        id: "EXT-HSTS-PRELOAD",
        category: CheckCategory::External,
        title: "Домен отсутствует в HSTS preload списке",
        base_severity: Some(2.0),
        remediation: "Выполнив требования HSTS, отправить заявку в hstspreload.org; следить за сроками удаления.",
    },
    CheckDefinition {
        id: "EXT-SBOM-CVE",
        category: CheckCategory::External,
        title: "Компонент SBOM совпал с CVE",
        base_severity: None,
        remediation: "Обновить компонент до версии, закрывающей CVE, или применить компенсирующие меры.",
    },
    CheckDefinition {
        id: "EXT-TARPIT-DECOY",
        category: CheckCategory::External,
        title: "Обнаружены порты-ловушки (Tarpit/Blackhole)",
        base_severity: Some(4.0),
        remediation: "Уточнить назначение адреса; порты-ловушки скрывают реальную поверхность атаки или искажают скан.",
    },
    CheckDefinition {
        id: "EXT-EXPLOIT-SQLI",
        category: CheckCategory::External,
        title: "SQL-инъекция подтверждена безопасными payload'ами",
        base_severity: Some(8.0),
        remediation: "Перейти на параметризованные запросы; тест подтверждён только безопасными проверками (булев diff/ошибка/SLEEP ≤5).",
    },
    CheckDefinition {
        id: "EXT-EXPLOIT-RCE",
        category: CheckCategory::External,
        title: "Выполнение команд подтверждено (read-only)",
        base_severity: Some(9.0),
        remediation: "Запретить передачу пользовательского ввода в командную строку; шелл не получался, только маркер echo/id.",
    },
    CheckDefinition {
        id: "EXT-EXPLOIT-LFI",
        category: CheckCategory::External,
        title: "LFI подтверждена чтением безобидных файлов",
        base_severity: Some(7.0),
        remediation: "Фильтровать пути, запретить ../ и абсолютные пути; читались только /proc/version и win.ini.",
    },
    CheckDefinition {
        id: "EXT-ACTIVE-TOKEN",
        category: CheckCategory::External,
        title: "Токен принадлежности цели не подтверждён",
        base_severity: Some(2.0),
        remediation: "Разместить /.well-known/security-audit.txt с токеном из договора; без него активные действия заблокированы.",
    },
    CheckDefinition {
        id: "EXT-ALT-HOSTNAME",
        category: CheckCategory::External,
        title: "Обнаружены дополнительные адреса на том же IP",
        base_severity: Some(5.0),
        remediation: "Проверить назначение адресов и PTR-записей; чужие hostname на том же IP не должны обслуживаться проверяемым сервисом.",
    },
    CheckDefinition {
        id: "WIN-DEFENDER-OFF",
        category: CheckCategory::Windows,
        title: "Microsoft Defender выключен",
        base_severity: Some(8.0),
        remediation: "Включить защиту Microsoft Defender или документированное корпоративное антивирусное решение.",
    },
    CheckDefinition {
        id: "WIN-FIREWALL-OFF",
        category: CheckCategory::Windows,
        title: "Профиль Windows Firewall выключен",
        base_severity: Some(8.0),
        remediation: "Включить межсетевой экран для применимых профилей сети.",
    },
    CheckDefinition {
        id: "WIN-RDP-NLA",
        category: CheckCategory::Windows,
        title: "RDP включён без NLA",
        base_severity: Some(8.0),
        remediation: "Включить Network Level Authentication и ограничить удалённый доступ.",
    },
    CheckDefinition {
        id: "WIN-SMB1",
        category: CheckCategory::Windows,
        title: "SMBv1 включён",
        base_severity: Some(8.0),
        remediation: "Отключить SMBv1 после проверки совместимости старых систем.",
    },
    CheckDefinition {
        id: "WIN-UAC-OFF",
        category: CheckCategory::Windows,
        title: "UAC выключен",
        base_severity: Some(6.0),
        remediation: "Включить User Account Control и проверить политики повышения привилегий.",
    },
    CheckDefinition {
        id: "WIN-BITLOCKER-OFF",
        category: CheckCategory::Windows,
        title: "Системный диск не зашифрован BitLocker",
        base_severity: Some(6.0),
        remediation: "Включить BitLocker согласно политике организации и сохранить ключ восстановления безопасно.",
    },
    CheckDefinition {
        id: "WIN-SECUREBOOT-OFF",
        category: CheckCategory::Windows,
        title: "Secure Boot выключен или не подтверждён",
        base_severity: Some(4.0),
        remediation: "Включить Secure Boot, если устройство и установленная ОС поддерживают его.",
    },
    CheckDefinition {
        id: "WIN-LOCAL-ADMINS",
        category: CheckCategory::Windows,
        title: "В локальной группе администраторов больше двух учётных записей",
        base_severity: Some(4.0),
        remediation: "Сократить состав локальных администраторов и применять управляемые локальные пароли.",
    },
    CheckDefinition {
        id: "WIN-GUEST-ON",
        category: CheckCategory::Windows,
        title: "Встроенная учётная запись Guest включена",
        base_severity: Some(5.0),
        remediation: "Отключить встроенную гостевую учётную запись, если она не требуется.",
    },
    CheckDefinition {
        id: "WIN-PASSWORD-POLICY",
        category: CheckCategory::Windows,
        title: "Локальная парольная политика слабая",
        base_severity: Some(4.0),
        remediation: "Настроить минимальную длину и блокировку учётной записи по политике организации.",
    },
    CheckDefinition {
        id: "WIN-UPDATES-MISSING",
        category: CheckCategory::Windows,
        title: "Обновления безопасности ожидают установки",
        base_severity: Some(7.0),
        remediation: "Установить ожидающие обновления безопасности в согласованное окно обслуживания.",
    },
    CheckDefinition {
        id: "WIN-SOFTWARE-CVE",
        category: CheckCategory::Windows,
        title: "Установленное ПО сопоставлено с CVE",
        base_severity: None,
        remediation: "Подтвердить точную версию и установить исправление либо удалить ненужное ПО.",
    },
];


pub fn all_checks() -> &'static [CheckDefinition] {
    &CHECKS
}


pub fn check_count() -> usize {
    CHECKS.len()
}


pub fn find_check(id: &str) -> Option<&'static CheckDefinition> {
    CHECKS.iter().find(|check| check.id == id)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{all_checks, find_check, CheckCategory};

    #[test]
    fn registry_contains_exactly_56_unique_checks() {
        let checks = all_checks();
        let ids: HashSet<&str> = checks.iter().map(|check| check.id).collect();
        assert_eq!(checks.len(), 56);
        assert_eq!(ids.len(), 56);
        assert_eq!(
            checks
                .iter()
                .filter(|check| check.category == CheckCategory::External)
                .count(),
            44
        );
        assert_eq!(
            checks
                .iter()
                .filter(|check| check.category == CheckCategory::Windows)
                .count(),
            12
        );
    }

    #[test]
    fn cve_severity_is_dynamic() {
        assert_eq!(
            find_check("EXT-CVE-KEV").map(|check| check.base_severity),
            Some(None)
        );
    }
}
