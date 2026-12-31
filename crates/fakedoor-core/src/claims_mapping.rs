//! The claims mapping policy of a service principal, which adds claims to the
//! tokens that follow the settings of its application.

use std::collections::HashSet;

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::control::{ControlError, Object, Property, parse};
use crate::extension::ExtensionName;
use crate::provisioning::Attribute;
use crate::user::User;

const LONGEST_DEFINITION: usize = 64 * 1024;
const MOST_CLAIMS: usize = 50;
const LONGEST_CLAIM_NAME: usize = 256;
const LONGEST_CONSTANT: usize = 1024;

/// How to read an attribute of a user, of which a list gives its first entry.
type ReadAttribute = fn(&User) -> Option<String>;

/// The attributes of a user that a policy can name, in lowercase.
const ATTRIBUTES: [(&str, ReadAttribute); 24] = [
    ("accountenabled", |user| Some(user.is_enabled().to_string())),
    ("city", |user| user.attribute(Attribute::City)),
    ("companyname", |user| owned(user.company_name())),
    ("country", |user| user.attribute(Attribute::Country)),
    ("createddatetime", |user| Some(user.created().to_rfc3339())),
    ("department", |user| user.attribute(Attribute::Department)),
    ("displayname", |user| user.attribute(Attribute::DisplayName)),
    ("employeeid", |user| user.attribute(Attribute::EmployeeId)),
    ("givenname", |user| user.attribute(Attribute::GivenName)),
    ("jobtitle", |user| user.attribute(Attribute::JobTitle)),
    ("mail", |user| user.attribute(Attribute::Mail)),
    ("mailnickname", |user| {
        user.attribute(Attribute::MailNickname)
    }),
    ("mobilephone", |user| user.attribute(Attribute::MobilePhone)),
    ("objectid", |user| user.attribute(Attribute::ObjectId)),
    ("officelocation", |user| owned(user.office_location())),
    ("othermail", |user| user.other_mails().first().cloned()),
    ("postalcode", |user| user.attribute(Attribute::PostalCode)),
    ("preferredlanguage", |user| {
        user.attribute(Attribute::PreferredLanguage)
    }),
    ("state", |user| user.attribute(Attribute::State)),
    ("streetaddress", |user| {
        user.attribute(Attribute::StreetAddress)
    }),
    ("surname", |user| user.attribute(Attribute::Surname)),
    ("telephonenumber", |user| {
        user.attribute(Attribute::BusinessPhones)
    }),
    ("userprincipalname", |user| {
        user.attribute(Attribute::UserPrincipalName)
    }),
    ("usertype", |user| owned(Some(user.user_type()))),
];

/// The other attributes that Entra ID documents, besides
/// `extensionattribute1` to `extensionattribute15`.
const ATTRIBUTES_NOT_EMULATED: [&str; 15] = [
    "assignedroles",
    "consentprovidedforminor",
    "creationtype",
    "dnsdomainname",
    "facsimiletelephonenumber",
    "lastpasswordchangedatetime",
    "netbiosname",
    "onpremisesdomainname",
    "onpremisesecurityidentifier",
    "onpremisesimmutableid",
    "onpremisessamaccountname",
    "onpremisessyncenabled",
    "onpremisesuserprincipalname",
    "preferreddatalocation",
    "proxyaddresses",
];

/// The claims that Entra ID lets no policy change, besides those with one of
/// [`RESTRICTED_PREFIXES`].
const RESTRICTED_CLAIMS: [&str; 183] = [
    ".",
    "_claim_names",
    "_claim_sources",
    "aai",
    "access_token",
    "account_type",
    "acct",
    "acr",
    "acrs",
    "actor",
    "actortoken",
    "ageGroup",
    "aio",
    "altsecid",
    "amr",
    "app_chain",
    "app_displayname",
    "app_res",
    "appctx",
    "appctxsender",
    "appid",
    "appidacr",
    "assertion",
    "at_hash",
    "aud",
    "auth_data",
    "auth_time",
    "authorization_code",
    "azp",
    "azpacr",
    "bk_claim",
    "bk_enclave",
    "bk_pub",
    "brk_client_id",
    "brk_redirect_uri",
    "c_hash",
    "ca_enf",
    "ca_policy_result",
    "capolids",
    "capolids_latebind",
    "cc",
    "cert_token_use",
    "child_client_id",
    "child_redirect_uri",
    "client_id",
    "client_ip",
    "cloud_graph_host_name",
    "cloud_instance_host_name",
    "cloud_instance_name",
    "CloudAssignedMdmId",
    "cnf",
    "code",
    "controls",
    "controls_auds",
    "credential_keys",
    "csr",
    "csr_type",
    "ctry",
    "deviceid",
    "dns_names",
    "domain_dns_name",
    "domain_netbios_name",
    "e_exp",
    "email",
    "endpoint",
    "enfpolids",
    "exp",
    "expires_on",
    "fido_auth_data",
    "fido_ver",
    "fwd",
    "fwd_appidacr",
    "grant_type",
    "graph",
    "group_sids",
    "groups",
    "hasgroups",
    "hash_alg",
    "haswids",
    "home_oid",
    "home_puid",
    "home_tid",
    "iat",
    "identityprovider",
    "idp",
    "idtyp",
    "in_corp",
    "instance",
    "inviteTicket",
    "ipaddr",
    "isbrowserhostedapp",
    "iss",
    "isViral",
    "jwk",
    "key_id",
    "key_type",
    "login_hint",
    "mam_compliance_url",
    "mam_enrollment_url",
    "mam_terms_of_use_url",
    "mdm_compliance_url",
    "mdm_enrollment_url",
    "mdm_terms_of_use_url",
    "msgraph_host",
    "msproxy",
    "nameid",
    "nbf",
    "netbios_name",
    "nickname",
    "nonce",
    "oid",
    "on_prem_id",
    "onprem_sam_account_name",
    "onprem_sid",
    "openid2_id",
    "origin_header",
    "password",
    "platf",
    "polids",
    "pop_jwk",
    "preferred_username",
    "previous_refresh_token",
    "primary_sid",
    "prov_data",
    "puid",
    "pwd_exp",
    "pwd_url",
    "rdp_bt",
    "redirect_uri",
    "refresh_token",
    "refresh_token_issued_on",
    "refreshtoken",
    "request_nonce",
    "resource",
    "rh",
    "role",
    "roles",
    "rp_id",
    "rt_type",
    "scope",
    "scp",
    "secaud",
    "sid",
    "signature",
    "signin_state",
    "source_anchor",
    "src1",
    "src2",
    "sub",
    "target_deviceid",
    "tbid",
    "tbidv2",
    "tenant_ctry",
    "tenant_display_name",
    "tenant_id",
    "tenant_region_scope",
    "tenant_region_sub_scope",
    "thumbnail_photo",
    "tid",
    "tokenAutologonEnabled",
    "trustedfordelegation",
    "ttr",
    "unique_name",
    "upn",
    "user_agent",
    "user_setting_sync_url",
    "username",
    "uti",
    "ver",
    "verified_primary_email",
    "verified_secondary_email",
    "vnet",
    "vsm_binding_key",
    "wamcompat_client_info",
    "wamcompat_id_token",
    "wamcompat_scopes",
    "wids",
    "win_ver",
    "x5c_ca",
    "xcb2b_rclient",
    "xcb2b_rcloud",
    "xcb2b_rtenant",
    "ztdid",
];

const RESTRICTED_PREFIXES: [&str; 2] = ["xms_", "extn."];

fn owned(text: Option<&str>) -> Option<String> {
    text.map(str::to_owned)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct PolicySpec {
    display_name: Option<String>,
    definition: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    #[serde(rename = "ClaimsMappingPolicy")]
    policy: Object<DefinedPolicy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct DefinedPolicy {
    version: u8,
    include_basic_claim_set: Value,
    claims_schema: Vec<Object<SchemaEntry>>,
    #[serde(default)]
    claims_transformation: Property<IgnoredAny>,
    #[serde(default)]
    claims_transformations: Property<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct SchemaEntry {
    source: Option<String>,
    #[serde(rename = "ID")]
    id: Option<String>,
    #[serde(rename = "ExtensionID")]
    extension_id: Option<String>,
    value: Option<String>,
    jwt_claim_type: String,
    #[serde(rename = "SamlClaimType")]
    _saml_claim_type: Option<String>,
}

/// A policy, with its definition as the configuration wrote it.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClaimsMappingPolicy {
    display_name: Option<String>,
    definition: [String; 1],
    #[serde(skip)]
    claims: Vec<MappedClaim>,
}

#[derive(Clone, Debug)]
struct MappedClaim {
    name: String,
    source: Source,
}

#[derive(Clone, Debug)]
enum Source {
    Attribute(ReadAttribute),
    Extension(ExtensionName),
    Constant(String),
}

impl ClaimsMappingPolicy {
    pub(crate) fn from_spec(spec: PolicySpec) -> Result<Self, ControlError> {
        let definition: [String; 1] =
            spec.definition.try_into().ok().ok_or_else(|| {
                ControlError::invalid("definition", "expected a list with one text")
            })?;
        let [text] = &definition;
        let claims = read_definition(text).map_err(|error| error.within("definition[0]"))?;
        Ok(Self {
            display_name: spec.display_name,
            definition,
            claims,
        })
    }

    /// The names and the values of the claims in a token, which is for `user`
    /// or for the client alone. A claim without a value is left out.
    pub(crate) fn claims(&self, user: Option<&User>) -> impl Iterator<Item = (String, Value)> {
        self.claims.iter().filter_map(move |claim| {
            let value = match &claim.source {
                Source::Attribute(read) => read(user?)?,
                Source::Extension(name) => user?.extensions.get(name)?.clone(),
                Source::Constant(text) => text.clone(),
            };
            Some((claim.name.clone(), Value::String(value)))
        })
    }
}

fn read_definition(text: &str) -> Result<Vec<MappedClaim>, ControlError> {
    if text.len() > LONGEST_DEFINITION {
        return Err(ControlError::invalid(
            "",
            format!("expected at most {LONGEST_DEFINITION} bytes"),
        ));
    }
    let Definition {
        policy: Object(policy),
    } = parse(text.as_bytes())?;
    policy
        .into_claims()
        .map_err(|error| error.within("ClaimsMappingPolicy"))
}

impl DefinedPolicy {
    fn into_claims(self) -> Result<Vec<MappedClaim>, ControlError> {
        for (field, transformations) in [
            ("ClaimsTransformation", self.claims_transformation),
            ("ClaimsTransformations", self.claims_transformations),
        ] {
            if !matches!(transformations, Property::Absent) {
                return Err(ControlError::invalid(
                    field,
                    "claims transformations are not emulated",
                ));
            }
        }
        if self.version != 1 {
            return Err(ControlError::invalid("Version", "expected 1"));
        }
        check_basic_claims(&self.include_basic_claim_set)
            .map_err(|reason| ControlError::invalid("IncludeBasicClaimSet", reason))?;
        if self.claims_schema.len() > MOST_CLAIMS {
            return Err(ControlError::invalid(
                "ClaimsSchema",
                format!("expected at most {MOST_CLAIMS} entries"),
            ));
        }
        let mut names = HashSet::new();
        let mut claims = Vec::new();
        for (index, Object(entry)) in self.claims_schema.into_iter().enumerate() {
            let place = format!("ClaimsSchema[{index}]");
            let claim = entry.into_claim().map_err(|error| error.within(&place))?;
            if !names.insert(claim.name.clone()) {
                return Err(ControlError::invalid(
                    format!("{place}.JwtClaimType"),
                    "another entry has the same name",
                ));
            }
            claims.push(claim);
        }
        Ok(claims)
    }
}

/// Accepts the text and the JSON form of true, and fails with the reason.
fn check_basic_claims(included: &Value) -> Result<(), &'static str> {
    let is = |expected: bool| {
        let text = included.as_str();
        included.as_bool() == Some(expected)
            || text.is_some_and(|text| text.eq_ignore_ascii_case(&expected.to_string()))
    };
    if is(true) {
        Ok(())
    } else if is(false) {
        Err("the omission of the basic claim set is not emulated")
    } else {
        Err("expected the text `true`")
    }
}

impl SchemaEntry {
    fn into_claim(self) -> Result<MappedClaim, ControlError> {
        check_claim_name(&self.jwt_claim_type)
            .map_err(|reason| ControlError::invalid("JwtClaimType", reason))?;
        if self.source.as_ref().is_some_and(|source| source != "user") {
            return Err(ControlError::invalid(
                "Source",
                "expected `user`, because no other source is emulated",
            ));
        }
        let source = match (self.source, self.id, self.extension_id, self.value) {
            (Some(_), Some(id), None, None) => attribute(&id)
                .map(Source::Attribute)
                .map_err(|reason| ControlError::invalid("ID", reason))?,
            (Some(_), None, Some(name), None) => ExtensionName::parse(&name)
                .map(Source::Extension)
                .ok_or_else(|| {
                    ControlError::invalid(
                        "ExtensionID",
                        "expected the full name of an extension property",
                    )
                })?,
            (None, None, None, Some(constant)) => {
                if !(1..=LONGEST_CONSTANT).contains(&constant.len()) {
                    return Err(ControlError::invalid(
                        "Value",
                        format!("expected 1 to {LONGEST_CONSTANT} bytes"),
                    ));
                }
                Source::Constant(constant)
            }
            _ => {
                return Err(ControlError::invalid(
                    "",
                    "expected either `Source` with one of `ID` and `ExtensionID`, or `Value` alone",
                ));
            }
        };
        Ok(MappedClaim {
            name: self.jwt_claim_type,
            source,
        })
    }
}

fn check_claim_name(name: &str) -> Result<(), String> {
    let is_valid = (1..=LONGEST_CLAIM_NAME).contains(&name.len())
        && name.bytes().all(|byte| byte.is_ascii_graphic());
    if !is_valid {
        return Err(format!(
            "expected 1 to {LONGEST_CLAIM_NAME} printable ASCII characters without a space"
        ));
    }
    let has_restricted_prefix = RESTRICTED_PREFIXES.iter().any(|prefix| {
        name.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    });
    let is_restricted = RESTRICTED_CLAIMS
        .iter()
        .any(|restricted| restricted.eq_ignore_ascii_case(name));
    if has_restricted_prefix || is_restricted {
        return Err("the claim is restricted, so no policy can set it".to_owned());
    }
    Ok(())
}

fn attribute(id: &str) -> Result<ReadAttribute, &'static str> {
    let id = id.to_ascii_lowercase();
    if let Some((_, read)) = ATTRIBUTES.iter().find(|(name, _)| *name == id) {
        return Ok(*read);
    }
    let is_numbered = id
        .strip_prefix("extensionattribute")
        .is_some_and(|number| (1..=15).any(|known| known.to_string() == number));
    if is_numbered || ATTRIBUTES_NOT_EMULATED.contains(&id.as_str()) {
        Err("the attribute is not emulated")
    } else {
        Err("expected the name of a user attribute, such as department")
    }
}

#[cfg(test)]
mod tests {
    use super::{RESTRICTED_CLAIMS, attribute, check_claim_name, read_definition};

    #[test]
    fn restricted_claim_is_refused_in_any_case() {
        let prefixed = ["xms_edov", "extn.costCentre", "XMS_x", "Extn."];
        let issued = "_claim_names _claim_sources acr aio amr appid appidacr aud auth_time azp \
             azpacr email exp groups iat idp idtyp ipaddr iss login_hint nbf nonce oid \
             preferred_username rh roles scp sid sub tid unique_name upn uti ver xms_act_fct \
             xms_cc xms_idrel xms_par_app_azp xms_sub_fct"
            .split_whitespace();
        for name in RESTRICTED_CLAIMS.into_iter().chain(prefixed).chain(issued) {
            for name in [name.to_owned(), name.to_uppercase()] {
                let refused = check_claim_name(&name).expect_err("the claim is restricted");
                assert!(refused.contains("restricted"), "{name}: {refused}");
            }
        }
        for name in ["name", "given_name", "family_name", "extn", "xms", "x.y"] {
            assert_eq!(check_claim_name(name), Ok(()), "{name}");
        }
        assert_eq!(check_claim_name(&"n".repeat(256)), Ok(()));
        check_claim_name(&"n".repeat(257)).expect_err("the name is too long");
    }

    #[test]
    fn documented_attribute_that_no_user_has_is_told_from_an_unknown_one() {
        let numbered = (1..=15).map(|number| format!("extensionAttribute{number}"));
        let named = "assignedRoles consentProvidedForMinor creationType dnsDomainName \
             facsimileTelephoneNumber lastPasswordChangeDateTime netBiosName \
             onPremisesDomainName onPremiseSecurityIdentifier onPremisesImmutableId \
             onPremisesSamAccountName onPremisesSyncEnabled onPremisesUserPrincipalName \
             preferredDataLocation proxyAddresses"
            .split_whitespace()
            .map(str::to_owned);
        for id in named.chain(numbered) {
            let refused = attribute(&id).err();
            assert_eq!(refused, Some("the attribute is not emulated"), "{id}");
        }
        for id in [
            "extensionattribute16",
            "extensionattribute01",
            "usagelocation",
            "",
        ] {
            let refused = attribute(id).err();
            assert!(
                refused.is_some_and(|reason| reason.starts_with("expected")),
                "{id}"
            );
        }
    }

    #[test]
    fn truncated_or_corrupt_definition_is_an_error_without_its_text() {
        let text = r#"{"ClaimsMappingPolicy":{"Version":1,"IncludeBasicClaimSet":"true","ClaimsSchema":[{"Value":"hunter2","JwtClaimType":"region"}]}}"#;
        assert_eq!(read_definition(text).map(|claims| claims.len()), Ok(1));
        let truncated = (0..text.len()).filter_map(|end| text.get(..end));
        for corrupt in truncated.chain([
            "hunter2",
            r#"["hunter2"]"#,
            r#"{"ClaimsMappingPolicy":"hunter2"}"#,
        ]) {
            let error = read_definition(corrupt).expect_err("the definition is corrupt");
            assert!(!error.to_string().contains("hunter2"), "{corrupt}: {error}");
        }
    }
}
