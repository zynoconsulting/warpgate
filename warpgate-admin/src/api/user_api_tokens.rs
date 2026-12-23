use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, ModelTrait, QueryFilter, Set};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use warpgate_common::helpers::hash::{generate_ticket_secret, hash_secret};
use warpgate_common::{AdminPermission, UserId, WarpgateError};
use warpgate_common_http::RequestAuthorization;
use warpgate_common_http::errors::bad_request;
use warpgate_core::logging::CredentialChange;
use warpgate_db_entities::{ApiToken, User};

use super::common::audit_credential;
use super::{AdminContext, guard_user_mutation};

#[derive(Object)]
struct NewUserApiToken {
    label: String,
    expiry: OffsetDateTime,
}

#[derive(Object)]
struct IssuedUserApiToken {
    id: Uuid,
    secret: String,
}

#[derive(Object)]
struct UserApiTokenSummary {
    id: Uuid,
    label: String,
    expiry: OffsetDateTime,
}

#[derive(ApiResponse)]
enum GetUserApiTokensResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<UserApiTokenSummary>>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum CreateUserApiTokenResponse {
    #[oai(status = 201)]
    Created(Json<IssuedUserApiToken>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum DeleteUserApiTokenResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

pub struct Api;

#[OpenApi]
impl Api {
    #[oai(
        path = "/users/:user_id/api-tokens",
        method = "get",
        operation_id = "get_user_api_tokens",
        transform = "guard_user_mutation"
    )]
    async fn api_list(
        &self,
        admin: AdminContext,
        user_id: Path<UserId>,
    ) -> Result<GetUserApiTokensResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;
        let Some(user) = User::Entity::find_by_id(*user_id).one(db).await? else {
            return Ok(GetUserApiTokensResponse::NotFound);
        };
        let tokens = ApiToken::Entity::find()
            .filter(ApiToken::Column::UserId.eq(user.id))
            .all(db)
            .await?;
        let tokens = tokens
            .into_iter()
            .map(|token| UserApiTokenSummary {
                id: token.id,
                label: token.label,
                expiry: token.expiry,
            })
            .collect();

        Ok(GetUserApiTokensResponse::Ok(Json(tokens)))
    }

    #[oai(
        path = "/users/:user_id/api-tokens",
        method = "post",
        operation_id = "create_user_api_token",
        transform = "guard_user_mutation"
    )]
    async fn api_create(
        &self,
        admin: AdminContext,
        user_id: Path<UserId>,
        body: Json<NewUserApiToken>,
    ) -> Result<CreateUserApiTokenResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;
        // User tokens cannot issue replacement credentials.
        if matches!(admin.auth, RequestAuthorization::UserToken { .. }) {
            return Err(WarpgateError::NoAdminAccess);
        }

        let db = &admin.services().db;
        let Some(user) = User::Entity::find_by_id(*user_id).one(db).await? else {
            return Ok(CreateUserApiTokenResponse::NotFound);
        };

        let now = OffsetDateTime::now_utc();
        if body.expiry <= now {
            return Ok(CreateUserApiTokenResponse::BadRequest(bad_request(
                "Token expiry must be in the future",
            )));
        }
        let parameters = admin.parameters().await?;
        if let Some(max_seconds) = parameters.max_api_token_duration_seconds
            && body.expiry > now + Duration::seconds(max_seconds)
        {
            return Ok(CreateUserApiTokenResponse::BadRequest(bad_request(
                format!("Token expiry exceeds maximum allowed duration of {max_seconds} seconds"),
            )));
        }

        let secret = generate_ticket_secret();
        let token = ApiToken::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user.id),
            label: Set(body.label.clone()),
            secret_hash: Set(hash_secret(secret.expose_secret())),
            created: Set(now),
            expiry: Set(body.expiry),
        }
        .insert(db)
        .await?;

        audit_credential(
            &admin,
            CredentialChange::Created,
            "api_token",
            Some(&token.label),
            &user,
        );

        Ok(CreateUserApiTokenResponse::Created(Json(
            IssuedUserApiToken {
                id: token.id,
                secret: secret.expose_secret().clone(),
            },
        )))
    }

    #[oai(
        path = "/users/:user_id/api-tokens/:token_id",
        method = "delete",
        operation_id = "delete_user_api_token",
        transform = "guard_user_mutation"
    )]
    async fn api_delete(
        &self,
        admin: AdminContext,
        user_id: Path<UserId>,
        token_id: Path<Uuid>,
    ) -> Result<DeleteUserApiTokenResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;
        let Some(user) = User::Entity::find_by_id(*user_id).one(db).await? else {
            return Ok(DeleteUserApiTokenResponse::NotFound);
        };
        let Some(token) = ApiToken::Entity::find_by_id(*token_id)
            .filter(ApiToken::Column::UserId.eq(user.id))
            .one(db)
            .await?
        else {
            return Ok(DeleteUserApiTokenResponse::NotFound);
        };

        let label = token.label.clone();
        token.delete(db).await?;
        audit_credential(
            &admin,
            CredentialChange::Deleted,
            "api_token",
            Some(&label),
            &user,
        );

        Ok(DeleteUserApiTokenResponse::Deleted)
    }
}
