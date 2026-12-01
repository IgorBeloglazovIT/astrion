# Разработка Astrion

## Требования

- Rust 1.89.0 MSVC (закреплён в `rust-toolchain.toml`);
- Windows 10/11 x64 и MSVC Build Tools для desktop-сборки;
- Windows SDK и Strawberry Perl x64 для сборки bundled SQLCipher/OpenSSL;
- `cargo-deny` и `cargo-audit` для полной локальной проверки.

## Перед отправкой изменений

```powershell
cargo fmt --all --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
cargo audit
```

Новые зависимости должны соответствовать allowlist лицензий в `deny.toml`.
Нельзя добавлять телеметрию, скрытые сетевые обращения, обход авторизации,
эксплуатацию, подбор паролей, SYN/raw socket сканирование или сбор данных вне
явно заданного scope.

Ключевые решения оформляются ADR в `docs/adr/`. Изменения схемы БД добавляются
новой forward-only миграцией.
