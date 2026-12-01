use thiserror::Error;


#[derive(Debug, Error)]
pub enum CoreError {

    #[error("Некорректные данные: {0}")]
    Validation(String),


    #[error("Запись не найдена: {0}")]
    NotFound(String),


    #[error("Действие запрещено: {0}")]
    Authorization(String),


    #[error("Срок авторизации истёк: {0}")]
    AuthorizationExpired(String),


    #[error("Ошибка базы данных: {0}")]
    Database(#[from] rusqlite::Error),


    #[error("Ошибка файлового хранилища: {0}")]
    Io(#[from] std::io::Error),


    #[error("Не удалось обработать локальные данные")]
    Serialization(#[from] serde_json::Error),


    #[error("Ошибка резервной копии: {0}")]
    Archive(#[from] zip::result::ZipError),


    #[error("SQLCipher недоступен; база данных не будет открыта без шифрования")]
    SqlCipherUnavailable,


    #[error("Не удалось защитить ключ базы данных средствами Windows DPAPI")]
    Dpapi,


    #[error("Файл ключа повреждён или не соответствует текущему профилю Windows")]
    InvalidKey,


    #[error("Эта операция поддерживается только в Windows")]
    UnsupportedPlatform,


    #[error("Версия схемы базы данных новее версии приложения")]
    NewerSchema,


    #[error("Не удалось применить миграцию базы данных")]
    Migration(String),


    #[error("Соединение с базой данных недоступно")]
    DatabaseLock,
}

impl CoreError {

    pub const fn code(&self) -> &'static str {
        match self {
            Self::Validation(_) => "APP-VALIDATION",
            Self::NotFound(_) => "APP-NOT-FOUND",
            Self::Authorization(_) => "AUTH-001",
            Self::AuthorizationExpired(_) => "AUTH-002",
            Self::Database(_) => "DB-001",
            Self::Io(_) => "IO-001",
            Self::Serialization(_) => "DATA-001",
            Self::Archive(_) => "BACKUP-001",
            Self::SqlCipherUnavailable => "SEC-001",
            Self::Dpapi => "SEC-002",
            Self::InvalidKey => "SEC-003",
            Self::UnsupportedPlatform => "PLATFORM-001",
            Self::Migration(_) => "DB-002",
            Self::NewerSchema => "DB-003",
            Self::DatabaseLock => "DB-004",
        }
    }
}
