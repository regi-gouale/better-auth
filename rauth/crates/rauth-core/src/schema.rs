/// Describes the database schema for rauth tables.
/// This mirrors the TypeScript BetterAuthDBSchema.
#[derive(Debug, Clone)]
pub struct AuthSchema {
    pub tables: Vec<TableSchema>,
}

#[derive(Debug, Clone)]
pub struct TableSchema {
    pub name: String,
    pub fields: Vec<FieldSchema>,
}

#[derive(Debug, Clone)]
pub struct FieldSchema {
    pub name: String,
    pub field_type: FieldType,
    pub required: bool,
    pub returned: bool,
    pub input: bool,
    pub unique: bool,
    pub references: Option<Reference>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FieldType {
    String,
    Number,
    Boolean,
    Date,
    Json,
    StringArray,
    NumberArray,
}

#[derive(Debug, Clone)]
pub struct Reference {
    pub table: String,
    pub field: String,
}

pub fn get_base_schema() -> AuthSchema {
    AuthSchema {
        tables: vec![
            TableSchema {
                name: "user".to_string(),
                fields: vec![
                    FieldSchema { name: "id".to_string(), field_type: FieldType::String, required: true, returned: true, input: false, unique: true, references: None },
                    FieldSchema { name: "email".to_string(), field_type: FieldType::String, required: true, returned: true, input: true, unique: true, references: None },
                    FieldSchema { name: "emailVerified".to_string(), field_type: FieldType::Boolean, required: true, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "name".to_string(), field_type: FieldType::String, required: true, returned: true, input: true, unique: false, references: None },
                    FieldSchema { name: "image".to_string(), field_type: FieldType::String, required: false, returned: true, input: true, unique: false, references: None },
                    FieldSchema { name: "createdAt".to_string(), field_type: FieldType::Date, required: true, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "updatedAt".to_string(), field_type: FieldType::Date, required: true, returned: true, input: false, unique: false, references: None },
                ],
            },
            TableSchema {
                name: "session".to_string(),
                fields: vec![
                    FieldSchema { name: "id".to_string(), field_type: FieldType::String, required: true, returned: true, input: false, unique: true, references: None },
                    FieldSchema { name: "userId".to_string(), field_type: FieldType::String, required: true, returned: true, input: false, unique: false, references: Some(Reference { table: "user".to_string(), field: "id".to_string() }) },
                    FieldSchema { name: "token".to_string(), field_type: FieldType::String, required: true, returned: true, input: false, unique: true, references: None },
                    FieldSchema { name: "expiresAt".to_string(), field_type: FieldType::Date, required: true, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "ipAddress".to_string(), field_type: FieldType::String, required: false, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "userAgent".to_string(), field_type: FieldType::String, required: false, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "createdAt".to_string(), field_type: FieldType::Date, required: true, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "updatedAt".to_string(), field_type: FieldType::Date, required: true, returned: true, input: false, unique: false, references: None },
                ],
            },
            TableSchema {
                name: "account".to_string(),
                fields: vec![
                    FieldSchema { name: "id".to_string(), field_type: FieldType::String, required: true, returned: true, input: false, unique: true, references: None },
                    FieldSchema { name: "providerId".to_string(), field_type: FieldType::String, required: true, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "accountId".to_string(), field_type: FieldType::String, required: true, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "userId".to_string(), field_type: FieldType::String, required: true, returned: true, input: false, unique: false, references: Some(Reference { table: "user".to_string(), field: "id".to_string() }) },
                    FieldSchema { name: "accessToken".to_string(), field_type: FieldType::String, required: false, returned: false, input: false, unique: false, references: None },
                    FieldSchema { name: "refreshToken".to_string(), field_type: FieldType::String, required: false, returned: false, input: false, unique: false, references: None },
                    FieldSchema { name: "idToken".to_string(), field_type: FieldType::String, required: false, returned: false, input: false, unique: false, references: None },
                    FieldSchema { name: "scope".to_string(), field_type: FieldType::String, required: false, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "password".to_string(), field_type: FieldType::String, required: false, returned: false, input: false, unique: false, references: None },
                    FieldSchema { name: "createdAt".to_string(), field_type: FieldType::Date, required: true, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "updatedAt".to_string(), field_type: FieldType::Date, required: true, returned: true, input: false, unique: false, references: None },
                ],
            },
            TableSchema {
                name: "verification".to_string(),
                fields: vec![
                    FieldSchema { name: "id".to_string(), field_type: FieldType::String, required: true, returned: true, input: false, unique: true, references: None },
                    FieldSchema { name: "identifier".to_string(), field_type: FieldType::String, required: true, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "value".to_string(), field_type: FieldType::String, required: true, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "expiresAt".to_string(), field_type: FieldType::Date, required: true, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "createdAt".to_string(), field_type: FieldType::Date, required: true, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "updatedAt".to_string(), field_type: FieldType::Date, required: true, returned: true, input: false, unique: false, references: None },
                ],
            },
            TableSchema {
                name: "two_factor".to_string(),
                fields: vec![
                    FieldSchema { name: "id".to_string(), field_type: FieldType::String, required: true, returned: true, input: false, unique: true, references: None },
                    FieldSchema { name: "userId".to_string(), field_type: FieldType::String, required: true, returned: true, input: false, unique: true, references: Some(Reference { table: "user".to_string(), field: "id".to_string() }) },
                    FieldSchema { name: "secret".to_string(), field_type: FieldType::String, required: true, returned: false, input: false, unique: false, references: None },
                    FieldSchema { name: "verified".to_string(), field_type: FieldType::Boolean, required: true, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "createdAt".to_string(), field_type: FieldType::Date, required: true, returned: true, input: false, unique: false, references: None },
                    FieldSchema { name: "updatedAt".to_string(), field_type: FieldType::Date, required: true, returned: true, input: false, unique: false, references: None },
                ],
            },
        ],
    }
}
