# Передача контекста: Astrion

## Проект

- Рабочая папка: `D:\project\audit`
- Продукт: локальное Windows-приложение Astrion по пользовательскому ТЗ (40 стр.).
- Бренд Astrion: UI, заголовки, отчёты и документация обновлены; SVG — в
  `assets/astrion-logo.svg`. Rust crate/exe имена и `%LOCALAPPDATA%\MSPAudit`
  сохранены для обратной совместимости.
- Язык интерфейса: русский.
- Workspace: Rust crates `msp-audit-core`, `msp-audit-ui`, `msp-audit-app`,
  `msp-audit-win`, `msp-audit-cli`.
- Версия Rust закреплена в `rust-toolchain.toml`: 1.89.0 MSVC.
- Репозиторий Git инициализирован (`main`), коммитов не создавали.

## Ответы заказчика

1. Отсутствующий в материалах `msp-audit-spec.md` составлять по PDF — выполнено.
2. Авторизация — явное подтверждение оператора плюс ссылка/номер и срок — выполнено.
3. ASN и cloud account — только inventory, без сканирования — выполнено.
4. Сроки не учитывать, работать с максимальной полнотой — принято.

## Что уже реализовано

- Архитектурные документы, ADR, CI workflow, LICENSE, NOTICE, SECURITY и
  пользовательская/административная документация.
- SQLCipher + Windows DPAPI: ключ 32 байта, проверка `cipher_version`,
  WAL/foreign keys, `busy_timeout`, защита ключа в памяти.
- Embedded forward-only migration runner для `V1__initial_schema.sql`;
  транзакционное применение, сверка `schema_meta`/`PRAGMA user_version`,
  резервная копия перед обновлением существующей схемы.
- Доменные модели клиентов, проектов, scope/целей, авторизаций и активов.
- Валидация IDNA, URL без credentials, CIDR не шире `/24` IPv4 или `/120` IPv6,
  блокировка частных/служебных адресов без internal/mixed-проекта и отдельного
  разрешения; ASN/cloud inventory-only.
- Проверка авторизации перед внешним scan gate и отдельный gate локального
  Windows-аудита для совпадающего текущего хоста в internal/mixed проекте.
- Append-only `audit_log` с SQLite-триггерами; CRUD клиентов, проекты, цели,
  активы, настройки; восстановление архивного клиента с audit event; изоляция
  запросов по `client_id`.
- Риск-скоринг и risk bands/SLA; каталог всех 30 проверок.
- Finding upsert/dedup, статусы/история, false positive, авто-fixed после двух
  полных успешных чистых сканов.
- BLAKE3 snapshots и diff; CVE helper для базовых CPE, версий и диапазонов.
- CSV/JSON/DOCX/PDF экспорт находок с audit event.
- Офлайн-аудит вручную введённых response headers, DNS TXT и TLS-метаданных;
  сетевых запросов нет, результаты остаются в UI и не сохраняются.
- Ограниченный (64 МиБ) офлайн-импорт NVD 2.0, KEV, EPSS и OSV из выбранных
  оператором файлов через CLI; результаты, feed state и ошибки аудируются.
- UI egui: первичный мастер, клиенты/проекты/цели/активы/находки, снимки/diff,
  каталог проверок, журнал, локальный Windows-аудит, настройки, backup/restore.
- Windows-аудит read-only: Defender, firewall, RDP/NLA, SMBv1, UAC, BitLocker,
  Secure Boot; inventory установленного ПО из 32/64-bit Uninstall registry.
  Прямые участники BUILTIN\Administrators и встроенная Guest проверяются
  read-only PowerShell по SID; вложенные доменные группы не раскрываются.
  Три проверки остаются `Unavailable`: password policy (критерий не определён),
  Windows Updates (сетевой поиск не включён), software-CVE (фиды отсутствуют).
- ZIP backup/restore: зашифрованная БД + DPAPI key blob, path allowlist,
  anti-traversal/symlink/size limits, restore в новую папку и integrity check.
- Single-instance mutex, ежедневная ротация логов с очисткой старше 7 дней.
- Onboarding с дисклеймером, папкой данных, явной TCP-проверкой только
  `nvd.nist.gov:443`, пропуском фидов и созданием первого клиента.

## Безопасные границы и известные пробелы

- Внешние DNS/CT/HTTP/TLS/TCP-коллекторы и активное сканирование пока не
  реализованы. Текущая кнопка проверки допуска только локальная — она не
  запускает сетевой скан.
- Нет эксплуатации, brute-force, SYN/raw sockets, OS fingerprinting, поиска по
  всему интернету, сканирования ASN/cloud account.
- CLI импортирует ограниченные локальные NVD 2.0/KEV/EPSS/OSV файлы без сети;
  автоматическое скачивание, БДУ, сопоставление всего установленного ПО и полная
  карта top-100 ещё не реализованы.
- Hygiene score не вычисляется: формула в ТЗ не определена.
- Автоматическое скачивание фидов, расписание сканов, уведомления и white-label
  ещё не реализованы.
- Проверка Public Suffix List отложена до юридического согласования MPL-2.0:
  см. `docs/adr/0007-public-suffix-data.md`.
- ТЗ отсутствующий `msp-audit-spec.md` восстановлен как производная схема; см.
  `msp-audit-spec.md`.

## Проверки и окружение

Rust 1.89.0, Visual Studio 2022 MSVC + Windows SDK и Strawberry Perl x64
установлены. Git for Windows также содержит неполный MSYS Perl и GNU `link.exe`;
не добавлять `C:\Program Files\Git\usr\bin` в начало `PATH`.

Подтверждённый порядок сборки: сначала загрузить Developer Command Prompt, затем
поставить Strawberry Perl первым в `PATH` с delayed expansion. Первые ошибки
компиляции (зависимость `serde_json`, импорты, тип `AssetDraft.owner`, borrow
conflicts и логгер) исправлены.

После security-обновления `cargo test --workspace --all-targets` прошёл: 40
core-тестов и 1 Windows-тест; `cargo fmt --all --check` и
`cargo clippy --workspace --all-targets -- -D warnings` также прошли. Новый
прогон с SQLCipher 4.20.0 больше не выводил `VirtualLock` ошибок. Код включает
`PRAGMA cipher_memory_security = ON`.

`cargo-deny 0.20.2` и `cargo-audit 0.23.0` установлены и закреплены в CI.
Повторный `cargo deny check` прошёл для advisories, bans, licenses и sources.
`cargo audit` больше не находит CVE; остался один warning о unmaintained
`ttf-parser 0.25.1` (исправленной версии нет; используется транзитивно UI/font
стеком). Первоначальные CVE в `libsqlite3-sys` и `lopdf` устранены обновлениями
SQLCipher и `printpdf`. В `deny.toml` отражены BSL-1.0, OFL-1.1, Ubuntu Font
Licence, SQLite blessing и WTFPL.

После добавления локального CVE-feed импорта, офлайн-аудита сайта и Astrion UI
повторный тест прошёл: 44 core-теста и 1 Windows-тест. `cargo fmt --all --check`
и `cargo clippy --workspace --all-targets -- -D warnings` также прошли.
Офлайн-аудит сайта использует только вручную введённые evidence и не выполняет
сетевых запросов.

Release build текущего состояния успешно завершился. `msp-audit.exe --version`
и `--help`, CLI help, локальный NVD feed import и `integrity-check` на новой
disposable-БД прошли. Артефакты расположены в
`target\x86_64-pc-windows-msvc\release\`; GUI без параметров здесь не запускался.

```cmd
cmd.exe /d /v:on /c 'call "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat" -arch=x64 && set "PATH=C:\Strawberry\perl\bin;!PATH!" && "%USERPROFILE%\.cargo\bin\cargo.exe" build --workspace --release --target x86_64-pc-windows-msvc'
```

`Cargo.lock` сгенерирован Cargo; сохранить его в репозитории.

Добавлена кнопка «Разархивировать» для архивного клиента; действие пишет
`client.unarchived` в audit log. После изменения прошли fmt и Clippy
(`--lib --bins`). После закрытия запущенного приложения release build прошёл:
`target\x86_64-pc-windows-msvc\release\msp-audit.exe` обновлён. Тесты по просьбе
пользователя не запускались.

## Контекст продолжения чата (2026-11-23)

- Рабочая папка этой сессии — `D:\project\audit`; пользователь попросил не
  запускать тесты.
- `cargo fmt --all` выполнен, `cargo clippy --workspace --lib --bins -- -D warnings`
  прошёл. Последний release build также прошёл после закрытия ранее запущенного
  `msp-audit.exe`; тесты после этих изменений не запускались.
- В `crates/msp-audit-core/src/db.rs` добавлен `Database::unarchive_client`:
  он меняет `archived` в транзакции и записывает `client.unarchived` в append-only
  audit log. Во вкладке «Клиенты» кнопка «Разархивировать» появляется для
  выбранного архивного клиента. Сначала включить «Показывать архивные».
- Добавлен экран «Аудит сайта (офлайн)» в UI. Он требует выбранный URL-scope и
  действующую запись авторизации; анализирует вручную введённые HTTP-заголовки,
  SPF/DMARC/DKIM TXT и TLS-метаданные. Проверки: HSTS, CSP,
  X-Frame-Options/frame-ancestors, SPF, DMARC, известный DKIM selector, срок
  сертификата, self-signed и версия TLS. Для выводов об отсутствии данных
  требуется отметить снимок полным; неполные данные дают `Unavailable`.
- Офлайн-аудит не отправляет HTTP/DNS/TLS-запросов. Evidence и результаты не
  сохраняются, а очищаются при смене URL-scope. Не вставлять Cookie,
  Authorization, Set-Cookie или другие секреты. Cipher suites не оцениваются.
- Обновлены `USER_GUIDE.md`, `CHECKS.md`, `README.md` и `SECURITY.md`; описание
  офлайн-аудита также добавлено сюда. Полноценный сетевой сканер не реализован:
  пользователь отдельно просил его, но выбран безопасный офлайн-вариант.

## URL-first Website Audit follow-up (2026-11-23)

- Предыдущий офлайн-экран заменяется URL-first формой: вводимый URL должен
  совпадать с сохранённым URL-scope текущего проекта; для выбранного scope
  проверяются действующая authorization и точное значение URL.
- Добавлена bounded live-проверка: DNS A/AAAA, TXT домена и `_dmarc`, затем
  максимум один HTTPS HEAD к точному scope URL. Redirect, GET fallback, cookies,
  auth, body-read, crawl и port scan отключены.
- Для HTTP адреса DNS-данные остаются доступными, но HTTP/TLS не выполняется.
  Для HTTPS один DNS-адрес закрепляется; частные/служебные адреса запрещены для
  внешнего проекта, а link-local/зарезервированные диапазоны запрещены всегда.
- Authorization проверяется перед DNS и повторно непосредственно перед HEAD.
  Результаты и выбранные security headers остаются в памяти; полные response
  headers, Set-Cookie и тело не сохраняются. Missing data остаётся unavailable.
- DNS-ожидание ограничено 4 секундами на запрос, connect — 3 секундами, общий
  timeout HTTPS — 8 секундами. Для internal/mixed явное разрешение private IP
  привязано к выбранному URL и сбрасывается при смене scope.
- Обновлены README, USER_GUIDE, SECURITY, CHECKS, CHANGELOG, NOTICE и deny.toml.
  `cargo fmt --all -- --check`, `cargo check --workspace --all-targets`,
  `cargo clippy --workspace --all-targets -- -D warnings` и
  `cargo deny check` прошли. Тесты: 54 core, 7 UI-analysis и 1 Windows — все
  прошли. `cargo audit` не нашёл CVE; сохраняется прежнее предупреждение
  `RUSTSEC-2026-0192` для unmaintained `ttf-parser 0.25.1` (исправления нет).
- `cargo build --workspace --release --target x86_64-pc-windows-msvc` прошёл;
  `target\x86_64-pc-windows-msvc\release\msp-audit.exe --version` вернул
  `msp-audit 0.1.0`.

## Monochrome design pass (2026-11-24)

- По референсу пользователя задано направление «командный центр», но без цвета:
  чёрный фон, белая типографика, серые поверхности и границы.
- Обновлены глобальная egui-тема, группированная боковая навигация и верхняя
  панель; URL-экран получил крупный target-блок, метки режима, контекста и
  авторизации, карточки сводки и матрицу проверок. Статусы и предупреждения
  оформлены только оттенками серого.
- После дизайн-правок `cargo fmt --all -- --check`, workspace check, Clippy и все
  тесты прошли (54 core, 9 UI, 1 Windows). Повторная release-сборка
  `cargo build --workspace --release --target x86_64-pc-windows-msvc` прошла;
  EXE сообщает `msp-audit 0.1.0`.

## Monochrome design pass — завершение (2026-11-24, сессия «другого агента»)

- Другой агент оставил код в незавершённом состоянии: исправлены ошибки
  компиляции в `msp-audit-ui` (незаявленный `Color32` в `lib.rs`, лишний `mut`,
  нестабильный `str_as_str`, сигнатура `analyze`, `expect` после `is_none`,
  `unneeded_wildcard` в `design.rs`).
- Удалён мёртвый код и мёртвые константы (`draw_mono_tag`, `divider_dot`,
  `paint_card_title`, `card`, неиспользуемые `MONO_*`).
- Размер окна изменён с минимального `960x640` на `900x620`; карточки рядов
  перенесены на вертикальную стопку на узких окнах (helper `row_height`).
- Глобус: свечение и градиент карточек переведены на
  `Color32::from_rgba_premultiplied` (18 слоёв «свечения» в gamma-пространстве
  давали белый диск) — теперь 12 слоёв и слабый ореол; земля тёмнее (`160/16`),
  лучи тише (`70`).
- Ключ-значение в карточках: добавлен промежуток после двоеточия (`+6.0`); IPv6
  сокращается до первой группы и `+N`.
- Проверено: `cargo fmt --all -- --check`, `cargo check --workspace --all-targets`,
  `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test
  --workspace --all-targets` (54 core, 9 UI, 1 Windows — все зелёные),
  `cargo deny check` (ok), `cargo audit` (CVE нет, прежний warning
  `RUSTSEC-2026-0192` для unmaintained `ttf-parser 0.25.1`), release-сборка и
  `msp-audit.exe --version` → `msp-audit 0.1.0`.

## Polishing pass: поля и кнопки (2026-11-24, финальный штрих)

- Кнопка «Запустить проверку» (`design::primary_button`): текст метки теперь
  единый для всех состояний (с иконкой play и без — одна линия смещения,
  текст по горизонтали и вертикали центрирован относительно rect);
  цвет текста disabled переведён в новую палитрную константу
  `INK_DISABLED`; оверлей disabled-кнопки переведён на
  `Color32::from_rgba_premultiplied` (аналог gamma-ошибки `unmultiplied` у
  disabled overlay устранена).
- Глобальная тема (`apply_default_theme`): `style.spacing.button_padding`
  приведён к единому значению `vec2(14, 8)` — все стандартные кнопки
  (включая диалоговые и тулбарные) получают одинаковую высоту и паддинг.
- Поля ввода и кнопки: высота URL-поля и кнопки «Запустить проверку» —
  единое значение `46.0`; карточки-ряды перестраиваются в вертикальную
  стопку на узких окнах (helper `row_height`).

## Deep HTTP/TLS implementation batch (2026-11-24)

- Реализованы функции из списка продуктовых инструментов: deep-анализ
  HTTP security headers и deep TLS-проверки.
- `msp-audit-core/src/network.rs`: расширен набор наблюдаемых security
  headers (`cross-origin-opener-policy` добавлен к существующим HSTS/CSP/
  XFO/XCTO/Referrer-Policy/Permissions-Policy).
- `msp-audit-core/src/checks.rs`: добавлены определения проверок
  `EXT-HDR-REFERER`, `EXT-HDR-COOP`, `EXT-TLS-NBF`, `EXT-HDR-PERM`;
  каталог расширен с 30 до 34 проверок (внешний периметр 18 → 22, Windows 12),
  добавлена функция `check_count()`.
- `msp-audit-ui/src/website_audit_analysis.rs`: матрица проверок теперь
  формирует `EXT-HDR-REFERER`, `EXT-HDR-COOP`, `EXT-HDR-PERM` (по подтверждённому
  успешному HEAD-ответе; отсутствие/недостаточно restrictive → finding) и
  `EXT-TLS-NBF` (leaf-сертификат ещё не в валидном окне → finding; иначе passed).
  Парсер Permissions-Policy корректно обрабатывает несколько директив
  (`camera=(); microphone=();`).
- Тесты: добавлены 4 UI-теста на deep-проверки; полный прогон — все зелёный.
- Ограничение: полная **цепочка сертификатов** (chain) в evidence не
  реализована — public API reqwest 0.13 `TlsInfo` отдаёт только leaf-сертификат.
  Deep TLS-оценки работают на leaf (notBefore/notAfter/self-signed/version).

- Live-проверка теперь протокол-зависимая: для `https://` — pinned HTTPS HEAD +
  TLS (как раньше); для `http://` — bounded plain-HTTP HEAD (без TLS), после чего
  deep header-проверки (CSP/XFO/Referrer/COOP/Permissions) оцениваются по полученному
  ответу; HSTS/TLS-оценки для `http://` остаются unavailable. Реализован gate
  `before_http` для HTTP-ветки; тесты обновлены.

## Server-header outdated software check (2026-11-25)

- По списку продуктовых инструментов реализована оставшаяся проверка
  «Server header → CVE устаревшее ПО»: `EXT-SOFTWARE-OUTDATED`.
- `msp-audit-core/src/cve.rs`: добавлены `server_product_parts`,
  `server_product`, `server_product_mapping`, `assess_server_software`,
  `ServerSoftwareStatus`, `ServerSoftwareAssessment`, `affected_product_from_cpe`.
  Server header вида `product/version` (`nginx/1.18.0`, `Apache/2.4.41 (Unix)`,
  `Microsoft-IIS/8.5`) сопоставляется через product mapping; оценка сравнивает
  версию с локальными затронутыми диапазонами (`VersionBounds`).
- `msp-audit-core/src/checks.rs`: каталог расширен с 34 до 35 проверок (внешний
  периметр 22 → 23, Windows 12); новая проверка `EXT-SOFTWARE-OUTDATED` с
  `base_severity: None` (CVSS из локального CVE-кэша).
- `msp-audit-core/src/network.rs`: `server` добавлен в наблюдаемые headers
  (`OBSERVED_HTTP_HEADERS`, 9 заголовков); `Set-Cookie` и прочие неотобранные
  headers не сохраняются.
- `msp-audit-core/src/db.rs`: добавлен `Database::list_affected_products` —
  чтение затронутых CPE-записей из локального кэша фидов (без сетевых запросов).
- `msp-audit-ui/src/website_audit_analysis.rs`: матрица проверок получила
  `EXT-SOFTWARE-OUTDATED`; оценка выполняется только по подтверждённому успешному
  2xx HEAD-ответу, по `Server` header; статусы Finding/Passed/Unavailable;
  `analyze` принимает `&[AffectedProduct]`.

## Manual ticketing webhook payload (2026-11-25)

- Добавлен модуль `msp-audit-core/src/notifications.rs` с функцией
  `ticket_webhook_payload(&[Finding]) -> Value` и константой `TICKET_SOURCE`.
- Payload содержит только безопасные операционные поля (check_id, title, status,
  risk_score, cve_ids); evidence и служебные данные исключены. Приложение не
  отправляет payload наружу: оператор сам передаёт его в тикет-систему.

## Live-check address boundary cancellation (2026-11-26)

- Пользователь снял сетевой блок live-проверки: `bounded_website_audit` больше не
  отклоняет частные/служебные адреса и зарезервированные диапазоны (например
  резерв `198.18.18.18`, TEST-NET-2, ранее давал `RestrictedAddressBlocked`).
- Удалены: ранний return с `WebsiteAuditNotice::RestrictedAddressBlocked`, параметр
  `allow_internal` из `bounded_website_audit`, вспомогательную функцию
  `address_allowed_for_project`; функции сетевого ограничения
  (`address_is_never_connectable` и связанные) помечены `#[cfg(test)]`.
- Поток live-проверки после снятия блока: normalize → gate `before_dns` → DNS
  A/AAAA + TXT (`domain`, `_dmarc`) → pin первого адреса → gate `before_http` →
  pinned HTTPS HEAD (+TLS) для `https://` или bounded plain-HTTP HEAD для `http://`.
- Правила допуска на этапе авторизации сохранены:
  `validate_website_audit_scope` → `validate_scan_request` → `validate_internal_target`:
  для literal-целей (IP/CIDR) во внешних проектах по-прежнему требуется internal/mixed
  проект и явное разрешение через флажок UI («Разрешить private IP только для этой
  URL-цели»).
- Тесты обновлены: `restricted_ip_is_no_longer_blocked_and_http_stage_runs` теперь
  проверяет прохождение HTTP-стадии после авторизационного gate; полный прогон
  fmt/check/clippy/tests/release зелёный, `msp-audit.exe --version` → `msp-audit 0.1.0`.
- Документация SECURITY.md, CHECKS.md, USER_GUIDE.md, README.md, CHANGELOG.md,
  HANDOFF.md уточнена под снятие сетевого блока.

## Access-control deep checks: IDOR/BOLA, forced browsing, function-level (2026-11-26)

- По запросу пользователя реализованы deep-проверки доступа в Website Audit.
- `msp-audit-core/src/network.rs`: после подтверждённого HEAD выполняются bounded
  probe-запросы; `access_probe_urls` мутирует идентификаторы (numeric query-параметры
  и path-сегменты); allowlist `ADMIN_PROBE_PATHS` и `INTERNAL_PROBE_PATHS`;
  `MAX_ACCESS_PROBE_REQUESTS = 2`, `MAX_ACCESS_PROBE_TARGETS = 8; evidence несёт
  `access_probes: Vec<WebsiteAccessProbeEvidence>`.
- `msp-audit-core/src/checks.rs`: каталог расширен до 38 проверок (внешний периметр
  23 → 26): `EXT-IDOR` (8.0), `EXT-FORCED-BROWSE` (6.0), `EXT-FN-ACCESS` (7.0).
- `msp-audit-ui/src/website_audit_analysis.rs`: анализ probe-результатов:
  IDOR — finding при 2xx по изменённому идентификатору, pass при отказе, unavailable
  без идентификаторов; forced browse — finding при доступном админ-пути; function
  access — finding при доступной внутренней функции.
- Тесты: core +3 (probe URL), UI +5 (анализ); полный прогон зелёный (62 core, 21 UI, 1 WIN).

## Additional-address deep check: EXT-ALT-HOSTNAME via PTR (2026-11-27)

- По запросу пользователя реализована deep-проверка дополнительных адресов на IP
  проверяемого URL: `EXT-ALT-HOSTNAME` (base 5.0).
- `msp-audit-core/src/network.rs`: добавлены `DnsPtrStatus`, `DnsPtrEvidence`,
  `query_ptr`/`query_ptr_windows` (bounded DNS worker + DnsQuery_W с `DNS_TYPE_PTR`,
  имя PTR собирается из reverse-формата IPv4/IPv6), `reverse_dns_name`; evidence
  несёт поле `ptr`.
- `msp-audit-core/src/checks.rs`: каталог расширен до 39 проверок (внешний периметр
  27): `EXT-ALT-HOSTNAME`.
- `msp-audit-ui/src/website_audit_analysis.rs`: анализ — PTR `Resolved` и чужие names
  дают Finding, совпадение с проверяемым хостом — Passed, недостоверный PTR —
  Unavailable.
- Тесты: core +2 (reverse DNS), UI +3 (анализ); полный прогон зелёный (63 core, 24 UI, 1 WIN).

## Maximum IP audit window (2026-11-27)

- По решению пользователя ограниченный вариант IP-окна заменён максимальной
  проверкой одного адреса по явной команде оператора («Полное сканирование IP»).
- `msp-audit-core/src/network.rs`: `scan_tcp_ports` (пул 256 connect-воркеров),
  `scan_all_tcp_ports` (1–65535), `read_service_banner` (чтение баннера без
  отправки команд), `parse_service_banner` (SSH-банта, пары `product/version`),
  `classify_port_service`, `ip_http_head` (HEAD к открытым портам), `ip_tls_head`
  (TLS-рукопожатие с `danger_accept_invalid_certs` для наблюдения leaf-сертификата),
  `probe_ip_port`, `full_ip_audit`; типы `IpPortEvidence` (порт, сервис, баннер,
  vendor/product/version, os_hint, tls, http) и `IpAuditEvidence`.
- `msp-audit-core/src/db.rs`: `CveMatch`, `ProductCveAssessment` и
  `Database::match_cves_for_product` — сопоставление наблюдённого
  vendor/product/version с локальным кэшем `cve_cpe`/`cves` (NVD/KEV/EPSS/OSV),
  до 64 CVE на продукт, сортировка по CVSS.
- `msp-audit-core/src/checks.rs`: добавлена проверка `EXT-MGMT-OPEN` (8.0);
  каталог 41 проверка, внешний периметр 29.
- `msp-audit-ui/src/website_audit_analysis.rs`: `analyze_ip` — EXT-PORT-OPEN
  (полный список открытых портов), EXT-PORT-SMB/RDP/DB, EXT-MGMT-OPEN,
  EXT-SOFTWARE-OUTDATED, EXT-CVE-KEV, EXT-CVE-EPSS, EXT-TLS-EXPIRED/SELFSIGNED/
  NBF/WEAK по наблюдённым сертификатам портов.
- `msp-audit-ui/src/lib.rs`: воркер IP-экрана вызывает `full_ip_audit`, собирает
  CVE-оценки через `match_cves_for_product` и передаёт `IpAuditRun`; экран
  показывает таблицу открытых портов (порт, сервис, продукт/версия, ОС, баннер)
  и список проверок.
- Прогресс IP-скана публикуется через атомики `IpScanProgress` и показывается в
  UI (процент портов с двумя знаками, число открытых портов, анализ сервисов);
  окно перерисовывается каждые 150 мс. Оптимизация: connect-таймаут 500 мс,
  512 воркеров, pre-scan well-known + типичных сервисных портов с ранней
  остановкой, если хост не отвечает ни на один из них (например, резервный
  TEST-NET адрес больше не «висит» на 3+ минуты). Фаза анализа сервисов идёт
  параллельным пулом 128 воркеров с общими HTTP/TLS-клиентами и таймаутом
  пробы 2 с: catch-all цели с десятками тысяч открытых портов анализируются
  за десятки минут вместо десятков часов.

## Tarpit detection (2026-11-29)

- По запросу пользователя реализовано обнаружение и фильтрация портов-ловушек.
- `msp-audit-core/src/tarpit.rs` (новый модуль): `TarpitScore` (+1 молчание в
  окне 2 с, +1 RST после запроса, +1 мусорный баннер, +2 зависание до жёсткого
  таймаута 5 с), `is_junk_banner` (>40% непечатаемых байтов), `BackoffState`
  (задержка 80/200/500 мс при доле сбросов ≥30/50/75% и ≥5 сбросов),
  `partition_tarpit`, порог по умолчанию 2.
- `network.rs`: `probe_ip_port_with` — стадии (1) пассивный баннер-граббинг с
  окном tarpit, (2) тестовый запрос HEAD / HTTP/1.0 по сырому сокету с жёстким
  окном (классификация Data/Reset/Hang/Closed), (3) обычный анализ; ранняя
  остановка проб ловушки; поля `tarpit`, `tarpit_score`, `tarpit_reasons`,
  `connection_reset` в `IpPortEvidence`; `IpAuditEvidence.tarpit_ports`;
  `full_ip_audit_with_progress(..., tarpit_threshold)` — backoff между пробами
  при массовых сбросах, разделение списков, `tracing::debug!` для сырого лога
  `Port N marked as Tarpit (Score: X). Hidden from main report`.
- `checks.rs`: `EXT-TARPIT-DECOY` (4.0); каталог 52, внешних 40.
- `website_audit_analysis.rs`: анализ `EXT-TARPIT-DECOY` (finding со списком
  примеров и причинами; исключение ловушек из CVE-матчинга — автоматически,
  т.к. они не в основном списке).
- UI: поле «Порог Tarpit» на экране IP-аудита (сохраняется в настройку
  `ip_tarpit_threshold` при запуске скана), секция «СКРЫТЫЕ ПОРТЫ-ЛОВУШКИ
  (TARPIT): N» с портами, score и причинами.
- Тесты: core +7 (score/junk/backoff/partition; интеграционные с локальными
  слушателями: молчаливый tarpit, мусорный баннер, обычный HTTP не ловушка);
  полный прогон зелёный (94 core, 36 UI, 1 WIN).

## Active verification: Dead Man's Switch, read-only exploits, legal log, auto-remediation (2026-11-29)

- По решению пользователя («разрешаю всё») реализованы границы и активный
  режим по спецификации.
- `migrations/V3__legal_log.sql`: `scope_authorizations.verification_token`,
  таблица `legal_log` с триггерами append-only.
- `kill_switch.rs`: флаг + файл-кран `<data_dir>\kill-switch`; проверка перед
  каждым активным запросом.
- `scope_token.rs`: `verify_scope_token` — HTTPS→HTTP GET
  `/.well-known/security-audit.txt`, лимит 64 КиБ, точное совпадение токена.
- `exploit_safe.rs`: последовательный движок (задержка 400 мс, без
  параллелизма по хосту); перед каждым запросом gates (kill switch, токен);
  векторы SQLi (булев diff, error-signature, SLEEP(≤5)), RCE (echo-маркер,
  id-вывод; без шелла), LFI (белый список); soft-404 детект; обход WAF до 3
  попыток (UA/URL-кодирование/XFF) с честным завершением; каждый запрос —
  запись в `legal_log` (payload + SHA-256 тела).
- `legal_log.rs` + `db.rs`: хеш-цепочка SHA256(prev|ts|actor|action|payload|
  response_hash), `legal_log_append/tail/verify`.
- `remediation.rs`: Cloudflare API (token+zone из договора), правило
  Block /admin, health-check сразу и через 5 минут (ROLLBACK_CHECK_DELAY),
  авто-rollback при 5xx, всё в юридическом логе.
- `checks.rs`: +4 (`EXT-EXPLOIT-SQLI` 8.0, `EXT-EXPLOIT-RCE` 9.0,
  `EXT-EXPLOIT-LFI` 7.0, `EXT-ACTIVE-TOKEN` 2.0); каталог 56, внешних 44.
- UI: экран «Активная верификация» (запуск, KILL SWITCH кнопки, Cloudflare
  поля + Фикс/Откат, просмотр юридического лога + проверка целостности);
  статус Dead Man's Switch; проверка наличия токена перед запуском.
- Тесты: core +11 (kill switch, токен-мок, SQLi два сигнала, лог-цепочка
  через ...), UI +2; полный прогон зелёный (105 core, 38 UI, 1 WIN).

## Full-audit pipeline: one button (2026-11-29)

- Экран «Полный аудит» (`Screen::FullAudit`, первый в разделе «Анализ»):
  один URL → последовательный конвейер в одном воркере.
  1) `bounded_website_audit` (DNS/PTR/HEAD/TLS/probes) с gates: kill switch +
     повторная авторизация перед DNS и HTTP; анализ через единый helper
     `analyze_url_evidence` (Server→CVE, HSTS preload) — общий с обычным
     URL-экраном.
  2) IP адреса из DNS → `full_ip_audit_with_progress` (полный скан, сервисы,
     tarpit, TLS deep, CVE-матчинг по портам).
  3) `run_web_probe` (SQLi/XSS/exposed/creds) с gate (kill switch + авторизация
     перед каждым этапом).
  4) Активная верификация — только если в авторизации цели записан токен
     Dead Man's Switch, иначе Note «пропущена».
- События конвейера через канал (`FullAuditEvent`): стадия, прогресс скана
  (Arc<IpScanProgress>), чеки по секциям, notes, done/failed. UI: collapsible
  секции (URL/IP/Веб/Активная), таблица открытых портов, строка прогресса с
  процентом скана; статусная строка со стадией.
- Kill Switch проверяется: перед конвейером, в gates URL-этапа (перед DNS и
  перед HTTP), между стадиями 2→3→4, в gate веб-проверок и внутри движка
  активной верификации (уже было).
- Полный прогон зелёный (106 core, 38 UI, 1 WIN); release пересобран,
  `msp-audit 0.1.0`; смоук-запуск и dev-превью экрана `--screen full` — ок.

## FP-policy and active web checks (2026-11-28)

- По решению пользователя реализованы: FP-политика CVE (EPSS/KEV порог +
  backport-эвристика) и активные detection-only веб-проверки.
- `msp-audit-core/src/cve.rs`: `exploitation_likely` (KEV или EPSS ≥ 0.01),
  `backport_likely` (дистро-маркеры в версии и os_hint; `9.6p1` не маркер).
- `msp-audit-ui/src/website_audit_analysis.rs`: `EXT-SOFTWARE-OUTDATED` при
  отсутствии эксплуатируемых CVE даёт Observed с пометкой backport; для
  URL-аудита сигнатура `analyze` принимает CVE-оценки (вычисляются в
  `poll_website_audit` из Server header через `match_cves_for_product`).
- `msp-audit-core/src/web_probe.rs` (новый модуль): GET/POST-пробы с телом
  ≤256 КиБ, ≤2 редиректов; `probe_exposed_files` (allowlist 14 путей с
  сигнатурами), `probe_sqli` (нагрузка `'`, сигнатуры ошибок БД),
  `probe_xss_reflection` (маркер `astrion7qz`), `discover_login_panels`
  (парсинг форм), `probe_form_credentials` (до 300 пар) и `probe_basic_auth`
  (≤100); `run_web_probe` с авторизационным gate перед каждым этапом.
- `msp-audit-core/src/checks.rs`: +4 проверки (`EXT-WEB-SQLI` 7.0,
  `EXT-WEB-XSS-REFLECT` 5.0, `EXT-WEB-EXPOSED-FILES` 7.0,
  `EXT-WEB-DEFAULT-CREDS` 9.0); каталог 45, внешних 33.
- `msp-audit-ui`: новый экран «Веб-проверки» (`Screen::WebProbe`,
  `web_probe_analysis.rs`, модуль анализа + тесты); URL обязан совпадать с
  авторизованным URL-scope; gate перепроверяет авторизацию в фоне.
- Тесты: core +9, UI +3; полный прогон зелёный (80 core, 34 UI, 1 WIN).

## Final batch: TLS deep checks, dashboard, reports, online feeds, SBOM (2026-11-28)

- `msp-audit-core/src/tls_deep.rs` (новый модуль): `deep_tls_probe` — цепочка
  через rustls (danger-verifier + HEAD для завершения рукопожатия), связность
  issuer→subject, строгая проверка доверия reqwest для причины ошибки, legacy
  TLS 1.0/1.1/RC4/3DES через vendored OpenSSL (`legacy_handshake`), CRL по CDP
  (x509-parser `parse_x509_crl`, сравнение raw serial), embedded SCT по OID
  1.3.6.1.4.1.11129.2.4.2. Типы `DeepTlsEvidence`, `TlsChainEntry`, `CrlStatus`.
- `network.rs`: `IpPortEvidence.chain` (до двух TLS-портов IP-аудита),
  `WebsiteAuditEvidence.tls_deep` (URL-аудит, заполняется UI-воркером).
- `checks.rs`: +6 проверок (EXT-TLS-CHAIN 5.0, EXT-TLS-LEGACY 6.0,
  EXT-TLS-REVOKED 7.0, EXT-TLS-CT 3.0, EXT-HSTS-PRELOAD 2.0, EXT-SBOM-CVE CVSS);
  каталог 51, внешних 39.
- `website_audit_analysis.rs`: `analyze_tls_deep` (4 проверки),
  `analyze_hsts_preload`; URL-аудит принимает `hsts_preloaded`.
- `db.rs`: миграция V2 (`hsts_preload`), `import_hsts_preload`,
  `hsts_preload_contains` (subdomain через include_subdomains), `import_feed_bytes`,
  `feed_last_success`, экспорт `export_findings_defectdojo`, CVSS/KEV/EPSS и
  приоритет в PDF/DOCX (`cve_report_line`, `priority_line`), helpers
  `applied_schema_version` (фикс совпадения user_version/schema_meta в цикле).
- `feed_update.rs` (новый модуль): `update_nvd_online` (NVD API 2.0,
  инкрементально по lastModified, paging 2000, 6 c/1.2 с задержка),
  `update_kev_online`, `update_feeds_online`.
- `sbom.rs` (новый модуль): `parse_cyclonedx`, `match_sbom` (через
  `match_cves_for_product`), `save_sbom_findings` (только exploitation_likely).
- UI: дашборд (`dashboard.rs`: фильтры периода/проекта/check_id, столбчатый,
  линейный и топ-бар графики на painter), кнопка DefectDojo на «Находках»,
  «Обновить фиды онлайн» + NVD-ключ в «Настройках».
- CLI: `import-sbom` (опционально client/project/asset), `import-hsts`.
- Зависимости: rustls 0.23, openssl 0.10 (vendored через SQLCipher), time в core.
- Тесты: 87 core (+2 HSTS/SBOM), 36 UI (+2 TLS/HSTS), 1 WIN; полный прогон,
  fmt, clippy `-D warnings` зелёные.
- Тесты: core +6 (баннеры, классификация, scan, CVE-матчинг), UI +5 (анализ IP);
  полный прогон зелёный (71 core, 29 UI, 1 WIN). fmt/check/clippy `-D warnings`,
  `cargo deny check`, release-сборка и `msp-audit.exe --version` → `msp-audit 0.1.0` — ок.

## Остаток списка продуктовых инструментов (2026-11-25)

- Реализовано: deep-анализ HTTP/TLS, bounded live-проверка, устаревшее ПО по
  Server header (`EXT-SOFTWARE-OUTDATED`), manual ticketing payload.
- Осталось в работе/отложено: attack path graph (риск-скоринг из ТЗ уже
  реализован в `msp-audit-core/src/risk.rs`); Windows WDAC/AppLocker deep-проверки;
  Public Suffix List — юридически отложен (ADR 0007, MPL-2.0).

## UI preview (dev)

- `crates/msp-audit-app/examples/ui_preview.rs` — dev-only пример рендера экрана
  с демо-данными: `--size WxH --screen <name> --demo --out <path>`.
- Скриншоты финальных приемок: `astrion-900-demo.png`, `astrion-1280-demo.png`,
  `astrion-1280-final.png` (папка `C:\Users\User\AppData\Local\Temp\opencode`).
- Финальный вид на 900x620 и 1280x800 соответствует референсу: монохромный
  command-center, тёмный глобус, карточки-stacked на узком окне.
