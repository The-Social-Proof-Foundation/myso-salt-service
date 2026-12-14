//! An account's on-chain address aliases (`myso::address_alias`).
//!
//! A Google/Apple account whose recovery phrase is lost rotates to a new phrase whose key is added
//! as an address alias of the account (its address never changes). That key then signs vault and
//! backup writes in place of the original phrase member. The client names the account's
//! `AddressAliases` object; it is trusted only when the fullnode shows it is that type, owned by
//! the account, and lists the signer. `address_alias::enable` is the only constructor and gives
//! the object to its sender, so an `AddressAliases` owned by the account is the account's own.

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use super::account::PhraseKey;

const ADDRESS_ALIASES_TYPE: &str = "0x2::address_alias::AddressAliases";

fn normalize_address(address: &str) -> String {
    let hex = address.trim().trim_start_matches("0x").to_lowercase();
    format!("0x{hex:0>64}")
}

/// `0x2::m::T` and `0x00…02::m::T` name the same type.
fn normalize_type(type_name: &str) -> String {
    match type_name.split_once("::") {
        Some((address, rest)) => format!("{}::{rest}", normalize_address(address)),
        None => type_name.to_string(),
    }
}

/// Check that `signer` is currently an address alias of `account_address`, reading the
/// account's `AddressAliases` object `aliases_object_id` from the fullnode.
pub async fn require_account_alias(
    http: &reqwest::Client,
    rpc_url: &str,
    account_address: &str,
    aliases_object_id: &str,
    signer: &PhraseKey,
) -> Result<()> {
    let response: Value = http
        .post(rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "myso_getObject",
            "params": [aliases_object_id.trim(), { "showContent": true, "showOwner": true, "showType": true }],
        }))
        .send()
        .await
        .context("fullnode request failed")?
        .json()
        .await
        .context("fullnode response was not JSON")?;
    let data = &response["result"]["data"];
    if data.is_null() {
        bail!("address aliases object not found");
    }
    let object_type = data["type"].as_str().context("address aliases object has no type")?;
    if normalize_type(object_type) != normalize_type(ADDRESS_ALIASES_TYPE) {
        bail!("object is not an AddressAliases");
    }
    let owner = data["owner"]["ConsensusAddressOwner"]["owner"]
        .as_str()
        .context("address aliases object is not owned by an address")?;
    if normalize_address(owner) != normalize_address(account_address) {
        bail!("address aliases object belongs to another account");
    }
    let fields = &data["content"]["fields"]["aliases"];
    let contents = fields["fields"]["contents"]
        .as_array()
        .or_else(|| fields["contents"].as_array())
        .context("address aliases object has no alias list")?;
    let signer_address = normalize_address(&signer.address());
    if !contents
        .iter()
        .filter_map(Value::as_str)
        .any(|alias| normalize_address(alias) == signer_address)
    {
        bail!("signer is not an address alias of the account");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_short_and_long_type_addresses_alike() {
        assert_eq!(
            normalize_type("0x2::address_alias::AddressAliases"),
            normalize_type("0x0000000000000000000000000000000000000000000000000000000000000002::address_alias::AddressAliases"),
        );
        assert_eq!(normalize_address("0xAB"), format!("0x{}ab", "0".repeat(62)));
    }
}
