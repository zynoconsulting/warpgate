use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use sea_orm_migration::prelude::*;

use crate::m00009_credential_models::public_key_credential;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        for credential in public_key_credential::Entity::find().all(db).await? {
            let Ok(mut key) = russh::keys::PublicKey::from_openssh(&credential.openssh_public_key)
            else {
                continue;
            };
            key.set_comment("");
            let normalized = key
                .to_openssh()
                .map_err(|error| DbErr::Migration(error.to_string()))?;
            if normalized != credential.openssh_public_key {
                let mut model: public_key_credential::ActiveModel = credential.into();
                model.openssh_public_key = Set(normalized);
                model.update(db).await?;
            }
        }

        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // The trailing comment is display metadata. The credential label remains intact.
        Ok(())
    }
}
