//! Rotating the user key of an account: the client makes a new user key, encrypts with it again
//! everything that the one before encrypted, and the vault takes it all in place of what it had.
//! This is what locks out whoever knows an earlier master password: the user key encrypted with
//! the master key of that password, which the files of the vault folder and their copies can still
//! hold, unlocks the key before, which nothing new is encrypted with. It is also what locks out
//! whoever has the user key itself, such as from a device that was unlocked.
//!
//! The rotation comes with the new key encrypted with the master key of a master password: a new
//! one, which the master password is changed to along with the key, after the current one is
//! checked (`POST accounts/key-management/rotate-user-account-keys`), or the one that the account
//! has, which stays (`POST accounts/key-management/rotate-user-keys`, which the Bitwarden SDK
//! makes). The latter comes with nothing that tells the master password, as it does to the
//! Bitwarden server, which takes it with the token: the client checks the master password before
//! it makes the rotation. The rotation comes with the private key of the account encrypted with
//! the new key as well, and every item and folder of the vault encrypted with it. It is refused unless it has each of them, as one that it leaves out
//! would stay encrypted with a key that the vault no longer has, and so is one that leaves out the
//! key of an attachment. The key pair of the account stays the same, which a vault that has no
//! public key of the account cannot tell, as does how the master key is derived. The account gets
//! a new security stamp. The Bitwarden SDK says the ID of the new key, which is recorded, and that
//! of the key before, which has to be the one that the vault has recorded: a client that rotates
//! another one has not synced since another device rotated it. Without the ID of the new key, the
//! account has no recorded ID of its user key until a client records it.
//!
//! The SDK first asks what else the user key is shared with, to encrypt the new one for it as well
//! (`GET accounts/key-management/key-rotation-data`): organizations that can recover the account,
//! emergency access, passkeys and trusted devices, of which an account of a local vault has none.
//!
//! The vault says which rotation made its user key: when and by which device (see
//! [`KeyRotation`]). A device that does not have the rotation yet still writes with the key
//! before, so every version in the file of a device says with which key it was written, and one
//! that was written with a later key is newer than one that was written with an earlier one,
//! whenever either was written (see [`crate::merge::Stamp`]). Such a device changes an item that
//! the rotation encrypted again, and the change is lost, or adds an item, which the new key does
//! not decrypt, but neither takes the place of what the rotation wrote, nor brings the private key
//! encrypted with the key before back. Once the rotation has come to the device, the tokens that
//! were issued before it are refused, so that the client, which still has the key before, does
//! not write with it: it logs the account out, to be logged in to with the new master password.
//!
//! The new key is of the encryption version of the one before: 1 (AES-CBC with HMAC), or 2, which
//! the SDK registers accounts with, and rotates. An account of version 2 has a key pair for signing
//! as well, whose key for signing is encrypted with the user key: a rotation of such an account is
//! refused unless it comes with that key encrypted with the new one, and the same verifying key, as
//! the key pair for signing stays the same, as the other one does. It comes with the public key of
//! the account signed with it, and the security state of the account, which are taken as they
//! come. A rotation that would give an account of version 1 the keys of version 2 is refused: the
//! local vault does not upgrade an account, which the SDK does only with a feature flag that is
//! never reported.

use serde_json::{Value, json};

use crate::account::{
    KEY_PASSWORD_VERIFIER, KEY_USER_KEY_ROTATION, is_password_hash, master_password_unlock,
    profile, recorded_user_key_id, to_master_password_unlock, user_key_rotation,
};
use crate::fs::FileSystem;
use crate::http::{
    LocalRequest, LocalResponse, bad_request, invalid_request_response, ok_empty_response,
};
use crate::json::{
    JsonObject, element, eq_ignore_case, int, int_or_null, into_object, is_blank, obj, string,
    string_or_null, with_fields, without_fields,
};
use crate::kdf::is_same_kdf;
use crate::merge::KeyRotation;
use crate::platform::Platform;
use crate::server::{LocalServer, Outcome};
use crate::store::{KEY_ACCOUNT, KEY_SYNC, ReadVault};
use crate::vault::with_rotated_items;
use crate::verifier::create_verifier;

const INVALID_PASSWORD_MESSAGE: &str = "Invalid master password.";
const UNLOCK_CHANGED_MESSAGE: &str =
    "The master key has to be derived the same way after the rotation as before it.";
const KEY_PAIR_CHANGED_MESSAGE: &str = "The key pair of the account has to stay the same.";
const NO_KEY_PAIR_MESSAGE: &str = "The vault has no key pair of the account to keep.";
const UPGRADE_MESSAGE: &str =
    "A local vault does not give an account the keys of encryption version 2 in a rotation.";
const SIGNING_KEY_LEFT_OUT_MESSAGE: &str =
    "The key for signing of the account has to be encrypted with the new user key as well.";
const SIGNING_KEY_PAIR_CHANGED_MESSAGE: &str =
    "The key pair for signing of the account has to stay the same.";
const NOT_CURRENT_USER_KEY_MESSAGE: &str =
    "The user key being rotated is not the current user key. Sync and try again.";
const OTHER_UNLOCKED_KEY_MESSAGE: &str = "The master password has to unlock the new user key.";

/// How a rotation that keeps the master password says that the account is unlocked with one
/// (`UnlockMethod`).
const UNLOCK_METHOD_MASTER_PASSWORD: i64 = 1;

/// The master password that a rotation comes with (`masterPasswordUnlockData`).
struct MasterPassword<'a> {
    /// The salt and the settings that the master key is derived with, and the new user key
    /// encrypted with that master key, in the form that the vault has them in.
    unlock: JsonObject,
    /// What the new master password is recognized by, and its hint, or `None` for the master
    /// password that the account has, which stays.
    new: Option<NewPassword<'a>>,
}

/// What a rotation tells of the master password that it changes the master password to.
struct NewPassword<'a> {
    /// What the master password is recognized by.
    authentication_hash: &'a str,
    hint: Option<&'a str>,
}

impl<'a> MasterPassword<'a> {
    /// Reads the new master password from the unlock data of a rotation that changes it, or
    /// returns `None` if any of it is missing.
    fn read_new(data: &'a JsonObject) -> Option<Self> {
        let unlock = json!({
            "salt": string(data, "email")?,
            "kdf": {
                "kdfType": int(data, "kdfType")?,
                "iterations": int(data, "kdfIterations")?,
                "memory": int_or_null(Some(data), "kdfMemory"),
                "parallelism": int_or_null(Some(data), "kdfParallelism"),
            },
            "masterKeyEncryptedUserKey": string(data, "masterKeyEncryptedUserKey")?,
        });
        let new = NewPassword {
            authentication_hash: string(data, "masterKeyAuthenticationHash")?,
            hint: string(data, "masterPasswordHint"),
        };
        Some(Self {
            unlock: into_object(unlock),
            new: Some(new),
        })
    }

    /// Reads the master password that the account has from the unlock data of a rotation that
    /// keeps it, or returns `None` if any of it is missing.
    fn read_kept(data: &JsonObject) -> Option<Self> {
        Some(Self {
            unlock: to_master_password_unlock(data)?,
            new: None,
        })
    }

    /// Returns `true` if the master key is derived the way that the unlock data of the vault
    /// says: from the same salt, with the same settings.
    fn is_derived_as(&self, unlock: &JsonObject) -> bool {
        let kdf = obj(&self.unlock, "kdf").zip(obj(unlock, "kdf"));
        let is_same = kdf.is_some_and(|(kdf, other)| is_same_kdf(kdf, other));
        is_same && string(&self.unlock, "salt") == string(unlock, "salt")
    }
}

/// The key pair of the account that a rotation or a registration comes with (`accountKeys`): its
/// public key, and its private key encrypted with the user key.
pub(crate) struct KeyPair<'a> {
    pub(crate) wrapped_private_key: &'a str,
    pub(crate) public_key: &'a str,
}

impl<'a> KeyPair<'a> {
    /// Reads the key pair from the account keys of a request, or returns `None` if any of it is
    /// missing. A client sends it twice, in fields that the Bitwarden server reads in turn.
    pub(crate) fn read(keys: &'a JsonObject) -> Option<Self> {
        let pair = obj(keys, "publicKeyEncryptionKeyPair");
        let field = |in_pair, alone| {
            let in_pair = pair.and_then(|pair| string(pair, in_pair));
            in_pair.or_else(|| string(keys, alone))
        };
        Some(Self {
            wrapped_private_key: field("wrappedPrivateKey", "userKeyEncryptedAccountPrivateKey")?,
            public_key: field("publicKey", "accountPublicKey")?,
        })
    }
}

/// The keys of encryption version 2 that a rotation comes with besides the key pair: the key for
/// signing encrypted with the new user key and its verifying key (`signatureKeyPair`), the public
/// key of the account signed with that key, and the security state of the account.
struct SigningKeys<'a> {
    wrapped_signing_key: &'a str,
    verifying_key: &'a str,
    signed_public_key: &'a str,
    /// In the form that the profile has it in.
    security_state: Value,
}

impl<'a> SigningKeys<'a> {
    /// Reads them from the account keys of a rotation, or returns `None` if any of them is
    /// missing.
    fn read(keys: &'a JsonObject) -> Option<Self> {
        let signature = obj(keys, "signatureKeyPair")?;
        let security = obj(keys, "securityState")?;
        let pair = obj(keys, "publicKeyEncryptionKeyPair")?;
        Some(Self {
            wrapped_signing_key: string(signature, "wrappedSigningKey")?,
            verifying_key: string(signature, "verifyingKey")?,
            signed_public_key: string(pair, "signedPublicKey")?,
            security_state: json!({
                "securityState": string(security, "securityState")?,
                "securityVersion": int(security, "securityVersion")?,
            }),
        })
    }

    /// Returns those of a rotation of an account with the keys, `None` for an account of
    /// encryption version 1, or the response that refuses the rotation (see the documentation of
    /// this module).
    fn of_rotation(
        account_keys: Option<&JsonObject>,
        keys: &'a JsonObject,
    ) -> Result<Option<Self>, LocalResponse> {
        let Some(account_keys) = account_keys.filter(|keys| has_signing_keys(keys)) else {
            if has_signing_keys(keys) {
                return Err(bad_request(UPGRADE_MESSAGE));
            }
            return Ok(None);
        };
        let signing_keys =
            Self::read(keys).ok_or_else(|| bad_request(SIGNING_KEY_LEFT_OUT_MESSAGE))?;
        let pair = obj(account_keys, "signatureKeyPair");
        let verifying_key = pair.and_then(|pair| string(pair, "verifyingKey"));
        if verifying_key != Some(signing_keys.verifying_key) {
            return Err(bad_request(SIGNING_KEY_PAIR_CHANGED_MESSAGE));
        }
        Ok(Some(signing_keys))
    }
}

/// The IDs of user keys that the Bitwarden SDK sends with a rotation: that of the key before
/// (`oldUserKeyId`), that of the new one (`newUserKeyId`), and that of the key that the master key
/// unlocks (`containedKeyId`), which is the new one.
struct UserKeyIds<'a> {
    before: Option<&'a str>,
    new: Option<&'a str>,
    unlocked: Option<&'a str>,
}

impl<'a> UserKeyIds<'a> {
    /// Reads them from a rotation and the data that its master password unlocks with.
    fn read(body: &'a JsonObject, unlock_data: &'a JsonObject) -> Self {
        let id = |object: &'a JsonObject, key| string(object, key).filter(|id| !is_blank(id));
        Self {
            before: id(body, "oldUserKeyId"),
            new: id(body, "newUserKeyId"),
            unlocked: id(unlock_data, "containedKeyId"),
        }
    }

    /// Returns the response that refuses the rotation for the IDs, or `None` if they are right,
    /// or not there to tell by.
    fn refusal(&self, vault: &JsonObject) -> Option<LocalResponse> {
        let differ = |id: Option<&str>, other: Option<&str>| {
            id.zip(other)
                .is_some_and(|(id, other)| !eq_ignore_case(id, other))
        };
        if differ(self.before, recorded_user_key_id(vault)) {
            return Some(bad_request(NOT_CURRENT_USER_KEY_MESSAGE));
        }
        if differ(self.unlocked, self.new) {
            return Some(bad_request(OTHER_UNLOCKED_KEY_MESSAGE));
        }
        None
    }
}

/// What a rotation comes with, whichever request it is made with.
struct Rotation<'a> {
    master_password: MasterPassword<'a>,
    /// The keys of the account, encrypted with the new user key.
    keys: &'a JsonObject,
    key_pair: KeyPair<'a>,
    /// Every item and folder of the vault, encrypted with the new user key (`accountData`).
    data: &'a JsonObject,
    user_key_ids: UserKeyIds<'a>,
}

impl<'a> Rotation<'a> {
    /// Reads a rotation that changes the master password, or returns `None` if any of it is
    /// missing.
    fn with_new_password(body: &'a JsonObject) -> Option<Self> {
        let unlock_data = obj(obj(body, "accountUnlockData")?, "masterPasswordUnlockData")?;
        let keys = obj(body, "accountKeys")?;
        Some(Self {
            master_password: MasterPassword::read_new(unlock_data)?,
            keys,
            key_pair: KeyPair::read(keys)?,
            data: obj(body, "accountData")?,
            user_key_ids: UserKeyIds::read(body, unlock_data),
        })
    }

    /// Reads a rotation that keeps the master password, or returns `None` if any of it is
    /// missing, or it is one of an account that is unlocked otherwise than with a master
    /// password, which no account of a local vault is.
    fn with_same_password(body: &'a JsonObject) -> Option<Self> {
        let method = obj(body, "unlockMethodData")?;
        if int(method, "unlockMethod")? != UNLOCK_METHOD_MASTER_PASSWORD {
            return None;
        }
        let unlock_data = obj(method, "masterPasswordUnlockData")?;
        let keys = obj(body, "wrappedAccountCryptographicState")?;
        Some(Self {
            master_password: MasterPassword::read_kept(unlock_data)?,
            keys,
            key_pair: KeyPair::read(keys)?,
            data: obj(body, "accountData")?,
            user_key_ids: UserKeyIds::read(body, unlock_data),
        })
    }
}

impl<F: FileSystem, P: Platform> LocalServer<F, P> {
    /// Replaces the user key of the account with the one that the client made, along with what the
    /// client encrypted again with it, and the master password with the new one that unlocks it,
    /// once the current one is checked (see the documentation of this module).
    pub(crate) async fn rotate_user_account_keys(
        &self,
        user_id: &str,
        vault: &ReadVault,
        request: &LocalRequest,
    ) -> Outcome {
        let body = request.json_body()?;
        if !is_password_hash(vault, string(&body, "oldMasterKeyAuthenticationHash")) {
            return Ok(bad_request(INVALID_PASSWORD_MESSAGE));
        }
        let Some(rotation) = Rotation::with_new_password(&body) else {
            return Ok(invalid_request_response());
        };
        self.rotate(user_id, vault, rotation).await
    }

    /// Replaces the user key of the account with the one that the client made, along with what the
    /// client encrypted again with it, keeping the master password, which unlocks the new key
    /// (see the documentation of this module).
    pub(crate) async fn rotate_user_keys(
        &self,
        user_id: &str,
        vault: &ReadVault,
        request: &LocalRequest,
    ) -> Outcome {
        let body = request.json_body()?;
        let Some(rotation) = Rotation::with_same_password(&body) else {
            return Ok(invalid_request_response());
        };
        self.rotate(user_id, vault, rotation).await
    }

    /// Makes the rotation, or refuses it (see the documentation of this module). Every item and
    /// folder of the vault gets a new revision date.
    async fn rotate(&self, user_id: &str, vault: &ReadVault, rotation: Rotation<'_>) -> Outcome {
        let master_password = rotation.master_password;
        let unlock = master_password_unlock(vault);
        if !unlock.is_some_and(|unlock| master_password.is_derived_as(unlock)) {
            return Ok(bad_request(UNLOCK_CHANGED_MESSAGE));
        }
        if let Some(refusal) = rotation.user_key_ids.refusal(vault) {
            return Ok(refusal);
        }
        // The key pair stays the same, which is told by the public key that the vault has.
        let Some(public_key) = public_key_of(vault) else {
            return Ok(bad_request(NO_KEY_PAIR_MESSAGE));
        };
        if public_key != rotation.key_pair.public_key {
            return Ok(bad_request(KEY_PAIR_CHANGED_MESSAGE));
        }
        let account_keys = obj(&profile(vault), "accountKeys").cloned();
        let signing_keys = match SigningKeys::of_rotation(account_keys.as_ref(), rotation.keys) {
            Ok(signing_keys) => signing_keys,
            Err(refusal) => return Ok(refusal),
        };
        let updated = match with_rotated_items(vault, rotation.data, user_id, &self.now()) {
            Ok(updated) => updated,
            Err(refusal) => return Ok(refusal),
        };
        let keys = RotatedKeys {
            pair: rotation.key_pair,
            signing: signing_keys,
            user_key_id: rotation.user_key_ids.new,
        };
        let updated = self.with_new_user_key(&updated, master_password, &keys);
        self.save(user_id, vault, &updated).await?;
        Ok(ok_empty_response())
    }

    /// Returns the vault with the new user key: the master password that unlocks it, the keys
    /// encrypted with it, and the rotation that made it, which this device makes now. A new master
    /// password comes with its verifier and its hint, in place of those of the one before. The
    /// account gets a new security stamp, and the ID of the new key in place of that of the key
    /// before, or none if the rotation does not say it.
    fn with_new_user_key(
        &self,
        vault: &JsonObject,
        master_password: MasterPassword<'_>,
        keys: &RotatedKeys<'_>,
    ) -> JsonObject {
        let now_millis = self.platform.now_millis();
        let previous = user_key_rotation(vault);
        let rotation = KeyRotation::next(previous.as_ref(), now_millis, self.store.device_id());
        let account = obj(vault, KEY_ACCOUNT).cloned().unwrap_or_default();
        let account = with_fields(&account, [(KEY_USER_KEY_ROTATION, rotation.to_json())]);
        let profile = profile(vault);
        let (account, profile) = match &master_password.new {
            Some(new) => (
                with_fields(
                    &account,
                    [(
                        KEY_PASSWORD_VERIFIER,
                        create_verifier(&self.platform, new.authentication_hash),
                    )],
                ),
                with_fields(&profile, [("masterPasswordHint", string_or_null(new.hint))]),
            ),
            None => (account, profile),
        };
        // The profile has them, as the rotation is refused for a vault without its public key.
        let account_keys = obj(&profile, "accountKeys").cloned().unwrap_or_default();
        let user_key = master_password
            .unlock
            .get("masterKeyEncryptedUserKey")
            .cloned();
        let profile = with_fields(
            &profile,
            [
                ("key", user_key.unwrap_or_default()),
                ("securityStamp", Value::String(self.new_id())),
                ("privateKey", Value::from(keys.pair.wrapped_private_key)),
                (
                    "accountKeys",
                    Value::Object(with_rotated_keys(&account_keys, keys)),
                ),
            ],
        );
        let sync = obj(vault, KEY_SYNC).cloned().unwrap_or_default();
        let user_decryption = obj(&sync, "userDecryption").cloned().unwrap_or_default();
        let user_decryption = with_fields(
            &without_fields(&user_decryption, &["userKeyId"]),
            [(
                "masterPasswordUnlock",
                Value::Object(master_password.unlock),
            )],
        );
        let user_decryption = match keys.user_key_id {
            Some(id) => with_fields(&user_decryption, [("userKeyId", Value::from(id))]),
            None => user_decryption,
        };
        let sync = with_fields(
            &sync,
            [
                ("profile", Value::Object(profile)),
                ("userDecryption", Value::Object(user_decryption)),
            ],
        );
        with_fields(
            vault,
            [
                (KEY_ACCOUNT, Value::Object(account)),
                (KEY_SYNC, Value::Object(sync)),
            ],
        )
    }
}

/// Returns `true` if the keys of an account have those of encryption version 2: a key pair for
/// signing, or the security state of the account.
fn has_signing_keys(keys: &JsonObject) -> bool {
    ["signatureKeyPair", "securityState"]
        .iter()
        .any(|key| element(keys, key).is_some_and(|value| !value.is_null()))
}

/// The public key of the account, if the vault has one.
fn public_key_of(vault: &JsonObject) -> Option<&str> {
    let profile = obj(obj(vault, KEY_SYNC)?, "profile")?;
    let pair = obj(obj(profile, "accountKeys")?, "publicKeyEncryptionKeyPair")?;
    string(pair, "publicKey")
}

/// What a rotation that is made replaces the keys of the account with.
struct RotatedKeys<'a> {
    pair: KeyPair<'a>,
    /// Those of encryption version 2, for an account that has them.
    signing: Option<SigningKeys<'a>>,
    /// The ID of the new user key, if the rotation says it.
    user_key_id: Option<&'a str>,
}

/// Returns the keys of the account, as the profile has them, with those of the rotation.
fn with_rotated_keys(account_keys: &JsonObject, keys: &RotatedKeys<'_>) -> JsonObject {
    let pair = obj(account_keys, "publicKeyEncryptionKeyPair").cloned();
    let pair = with_fields(
        &pair.unwrap_or_default(),
        [
            (
                "wrappedPrivateKey",
                Value::from(keys.pair.wrapped_private_key),
            ),
            ("publicKey", Value::from(keys.pair.public_key)),
        ],
    );
    let Some(signing) = &keys.signing else {
        return with_fields(
            account_keys,
            [("publicKeyEncryptionKeyPair", Value::Object(pair))],
        );
    };
    let signed_public_key = Value::from(signing.signed_public_key);
    let pair = with_fields(&pair, [("signedPublicKey", signed_public_key)]);
    let signature = obj(account_keys, "signatureKeyPair").cloned();
    let wrapped_signing_key = Value::from(signing.wrapped_signing_key);
    let signature = with_fields(
        &signature.unwrap_or_default(),
        [("wrappedSigningKey", wrapped_signing_key)],
    );
    with_fields(
        account_keys,
        [
            ("publicKeyEncryptionKeyPair", Value::Object(pair)),
            ("signatureKeyPair", Value::Object(signature)),
            ("securityState", signing.security_state.clone()),
        ],
    )
}
