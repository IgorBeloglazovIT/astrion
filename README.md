# Astrion

<p align="center">
  <img src="assets/astrion-logo.svg" alt="Astrion" width="560">
</p>

Локальное Windows-приложение Astrion для учёта клиентов и разрешённых областей аудита,
инвентаризации инфраструктуры и безопасной оценки рисков.

> Сканирование допускается только для целей с действующей записью авторизации.
> Приложение не эксплуатирует уязвимости, не подбирает пароли и не сканирует ASN
> или облачные аккаунты. Данные хранятся локально; скрытая телеметрия отсутствует.

## Текущее состояние

Проект реализуется по этапам ТЗ. В начальном срезе создаются:

- workspace из отдельных crates для приложения, UI, ядра, Windows-модуля и CLI;
- доменные модели клиента, проекта, цели и подтверждения авторизации;
- валидация целей и правило допуска к сканированию;
- локальная SQLCipher-БД с ключом, защищённым DPAPI;
- ручной инвентарь активов, аудит изменений, каталог 56 проверок;
- риск-скоринг, локальные CVE/version matching primitives, жизненный цикл
  находок, офлайн-импорт NVD/KEV/EPSS/OSV файлов, CSV/JSON/PDF/DOCX export,
  снимки и diff, ограниченная live-проверка точного авторизованного website URL;
- UI для клиентов, проектов, целей, активов и находок;
- read-only проверки текущего Windows-хоста и ZIP backup/restore.

Общий сканер и сетевые коллекторы не запускаются автоматически. По явной команде
оператора Website Audit может проверить только URL, точно совпадающий с активным
URL-scope и авторизацией: DNS A/AAAA и TXT, один HTTPS HEAD, сертификат TLS,
deep-проверки HTTP security headers, устаревшего серверного ПО по заголовку
`Server`, deep-проверки доступа: IDOR/BOLA через мутацию идентификатора,
forced browsing и function-level access с bounded probe-запросами, deep-проверка
дополнительных адресов на одном IP через bounded PTR-запрос (`EXT-ALT-HOSTNAME`),
а также отдельное IP-окно с максимальной проверкой адреса по явной команде
оператора: полный TCP-scan портов 1–65535 (`EXT-PORT-OPEN`), определение
сервисов, продукта/версии и ОС по баннерам, TLS-пробы и CVE-матчинг по локальным
фидам (`EXT-SOFTWARE-OUTDATED`, `EXT-CVE-KEV`, `EXT-CVE-EPSS`, `EXT-MGMT-OPEN`).
Редиректы, GET fallback и cookies/auth в website-проверке отключены;
сетевой блок частных/служебных адресов для live-проверки снят по решению пользователя,
правила допуска для literal-целей сохранены. `ASN` и
`cloud_account` в v1.0 поддерживаются только как инвентарные записи.

В Windows-аудите реально подключены локальные read-only источники для части
проверок; остальные явно отображаются как недоступные. Неизвестное состояние не
считается успешным или проваленным.

Website Audit не сохраняет результаты в БД. Он показывает только фактически
полученные данные; при неполном ответе статус остаётся «Не определено». Проверка
не выполняет crawl, поиск уязвимостей или массовое сканирование.

## Сборка на Windows

Требуется Rust 1.89.0 MSVC, компонент `rustfmt`, `clippy`, target
`x86_64-pc-windows-msvc`, MSVC Build Tools с Windows SDK и Strawberry Perl x64
(для сборки bundled OpenSSL/SQLCipher), а также CMake (для AWS-LC/Rustls).
Откройте Developer PowerShell for Visual Studio, затем выполните:

```powershell
rustup show
cargo fmt --all --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p msp-audit-app
```

При первом запуске база и DPAPI-защищённый ключ создаются в
`%LOCALAPPDATA%\MSPAudit`. Аргумент `--portable` выбирает `data\` рядом с
исполняемым файлом.

Локальные команды:

```powershell
cargo run -p msp-audit-cli -- integrity-check
cargo run -p msp-audit-cli -- backup --archive D:\Backups\msp-audit.zip
cargo run -p msp-audit-cli -- restore --archive D:\Backups\msp-audit.zip --destination D:\Restored\MSPAudit
cargo run -p msp-audit-app -- --data-dir D:\Restored\MSPAudit
```

DPAPI-ключ в ZIP-копии доступен только тому Windows-пользователю, который её
создал. Для переноса на другой компьютер потребуется отдельная процедура
перепротектирования ключа, которая пока не реализована.

## Структура

```text
crates/
  msp-audit-app/   desktop entry point
  msp-audit-core/  модели, правила, база данных, бизнес-логика
  msp-audit-ui/    экраны egui
  msp-audit-win/   только локальные Windows-проверки
  msp-audit-cli/   вспомогательные локальные команды
migrations/        DDL-схема SQLite/SQLCipher
docs/adr/          архитектурные решения
```

Подробности см. в [ARCHITECTURE.md](ARCHITECTURE.md), [CHECKS.md](CHECKS.md) и
[msp-audit-spec.md](msp-audit-spec.md).
