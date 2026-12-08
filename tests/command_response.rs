pub mod setup;

use std::{borrow::Cow, mem::DropGuard, path::PathBuf, sync::LazyLock};

use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt};
use hex_literal::hex;
use piv_authenticator::container::KeyReference;
use rand::{rng, seq::SliceRandom};
use serde::Deserialize;
use trussed_core::types::Location;

macro_rules! assert_eq_hex {
    ($left:expr, $right:expr $(,)?) => {
        match (&$left, &$right) {
            (left_val, right_val) => {
                if !(*left_val == *right_val) {
                    panic!("assertion `left == right` failed\n  left: {left_val:02x?}\n right: {right_val:02x?}");
                }
            }
        }
    };
    ($left:expr, $right:expr, $($arg:tt)+) => {
        match (&$left, &$right) {
            (left_val, right_val) => {
                if !(*left_val == *right_val) {
                    panic!("assertion `left == right` failed\n  left: {left_val:02x?}\n right: {right_val:02x?}");
                }
            }
        }
    };
}

// iso7816::Status doesn't support serde
#[derive(Deserialize, Debug, PartialEq, Clone, Copy, Default)]
enum Status {
    #[default]
    Success,
    MoreAvailable(u8),
    VerificationFailed,
    RemainingRetries(u8),
    UnspecifiedNonpersistentExecutionError,
    UnspecifiedPersistentExecutionError,
    WrongLength,
    LogicalChannelNotSupported,
    SecureMessagingNotSupported,
    CommandChainingNotSupported,
    SecurityStatusNotSatisfied,
    ConditionsOfUseNotSatisfied,
    OperationBlocked,
    IncorrectDataParameter,
    FunctionNotSupported,
    NotFound,
    NotEnoughMemory,
    IncorrectP1OrP2Parameter,
    KeyReferenceNotFound,
    InstructionNotSupportedOrInvalid,
    ClassNotSupported,
    UnspecifiedCheckingError,
}

impl From<iso7816::Status> for Status {
    fn from(value: iso7816::Status) -> Self {
        let tmp: u16 = value.into();
        tmp.try_into().unwrap()
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Debug, Deserialize)]
pub enum Algorithm {
    Tdes = 0x3,
    Rsa1024 = 0x6,
    Rsa2048 = 0x7,
    Aes128 = 0x8,
    Aes192 = 0xA,
    Aes256 = 0xC,
    P256 = 0x11,
    P384 = 0x14,

    P521 = 0x15,
    // non-standard!
    Rsa3072 = 0xE0,
    Rsa4096 = 0xE1,
    Ed25519 = 0xE2,
    X25519 = 0xE3,
    Ed448 = 0xE4,
    X448 = 0xE5,

    // non-standard! picked by Alex, but maybe due for removal
    P256Sha1 = 0xF0,
    P256Sha256 = 0xF1,
    P384Sha1 = 0xF2,
    P384Sha256 = 0xF3,
    P384Sha384 = 0xF4,
}
impl Algorithm {
    pub fn challenge_len(self) -> usize {
        match self {
            Self::Tdes => 8,
            Self::Aes256 => 16,
            _ => panic!(),
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Tdes => 24,
            Self::Aes256 => 32,
            _ => panic!(),
        }
    }
}

fn serialize_len(len: usize) -> heapless::Vec<u8, 3> {
    let mut buf = heapless::Vec::new();
    if let Ok(len) = u8::try_from(len) {
        if len <= 0x7f {
            buf.extend_from_slice(&[len]).ok();
        } else {
            buf.extend_from_slice(&[0x81, len]).ok();
        }
    } else if let Ok(len) = u16::try_from(len) {
        let arr = len.to_be_bytes();
        buf.extend_from_slice(&[0x82, arr[0], arr[1]]).ok();
    } else {
        panic!("Length is too long to be serialized");
    }
    buf
}

fn tlv(tag: &[u8], data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::from(tag);
    buf.extend_from_slice(&serialize_len(data.len()));
    buf.extend_from_slice(data);
    buf
}

fn build_command(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8], le: u16) -> Vec<u8> {
    iso7816::command::CommandBuilder::new(cla.try_into().unwrap(), ins.into(), p1, p2, data, le)
        .serialize_to_vec()
}

impl TryFrom<u16> for Status {
    type Error = u16;
    fn try_from(sw: u16) -> Result<Self, Self::Error> {
        Ok(match sw {
            0x6300 => Self::VerificationFailed,
            sw @ 0x63c0..=0x63cf => Self::RemainingRetries((sw as u8) & 0xf),

            0x6400 => Self::UnspecifiedNonpersistentExecutionError,
            0x6500 => Self::UnspecifiedPersistentExecutionError,

            0x6700 => Self::WrongLength,

            0x6881 => Self::LogicalChannelNotSupported,
            0x6882 => Self::SecureMessagingNotSupported,
            0x6884 => Self::CommandChainingNotSupported,

            0x6982 => Self::SecurityStatusNotSatisfied,
            0x6985 => Self::ConditionsOfUseNotSatisfied,
            0x6983 => Self::OperationBlocked,

            0x6a80 => Self::IncorrectDataParameter,
            0x6a81 => Self::FunctionNotSupported,
            0x6a82 => Self::NotFound,
            0x6a84 => Self::NotEnoughMemory,
            0x6a86 => Self::IncorrectP1OrP2Parameter,
            0x6a88 => Self::KeyReferenceNotFound,

            0x6d00 => Self::InstructionNotSupportedOrInvalid,
            0x6e00 => Self::ClassNotSupported,
            0x6f00 => Self::UnspecifiedCheckingError,

            0x9000 => Self::Success,
            sw @ 0x6100..=0x61FF => Self::MoreAvailable(sw as u8),
            other => return Err(other),
        })
    }
}

#[derive(Deserialize, Debug, Default)]
#[serde(deny_unknown_fields)]
enum TestFilesystem {
    #[default]
    Ram,
    Load(String),
    Dump(String),
}

impl TestFilesystem {
    fn with_tmpfile(&self, f: impl FnOnce(PathBuf)) {
        let copy_path = match self {
            Self::Ram => None,
            Self::Dump(s) => {
                return f(PathBuf::from(format!(
                    "tests/command_response_filesystems/{s}.lfs"
                )))
            }
            Self::Load(s) => Some(PathBuf::from(format!(
                "tests/command_response_filesystems/{s}.lfs"
            ))),
        };

        let tmpdir = tempfile::tempdir().unwrap();
        // Don't cleanup state on panic. Useful in the case of a panic.
        let tmpdir = DropGuard::new(tmpdir, |dir| {
            println!("Filesystem state stored at {:?}", dir.keep())
        });

        let path = tmpdir.path().to_path_buf().join("internal.lfs");

        if let Some(copy_path) = copy_path {
            std::fs::copy(copy_path, &path).unwrap();
        }

        f(path);

        DropGuard::dismiss(tmpdir);
    }
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct IoTest {
    name: String,
    cmd_resp: Vec<IoCmd>,
    #[serde(default)]
    uuid_config: UuidConfig,
    #[serde(default)]
    filesystem: TestFilesystem,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
enum OutputMatcher {
    Len(usize),
    All(#[serde(default)] Cow<'static, [OutputMatcher]>),
    Any(#[serde(default)] Cow<'static, [OutputMatcher]>),
    StartsWith(Cow<'static, str>),
    /// HEX data
    Data(Cow<'static, str>),
    Bytes(Cow<'static, [u8]>),
    NonZero,
}

impl Default for OutputMatcher {
    fn default() -> Self {
        MATCH_EMPTY
    }
}

fn parse_hex(data: &str) -> Vec<u8> {
    let tmp: String = data.split_whitespace().collect();
    hex::decode(tmp).unwrap()
}

impl OutputMatcher {
    fn validate(&self, data: &[u8]) -> bool {
        match self {
            Self::NonZero => data.iter().max() != Some(&0),
            Self::Data(expected) => {
                println!("Validating output with {expected}");
                data == parse_hex(expected)
            }
            Self::StartsWith(expected) => {
                println!("Validating output starts with {expected}");
                data.starts_with(&parse_hex(expected))
            }
            Self::Bytes(expected) => {
                println!("Validating output with {expected:02x?}");
                data == &**expected
            }
            Self::Len(len) => {
                println!("Validating output len {} with {len}", data.len());
                data.len() == *len
            }
            Self::All(matchers) => matchers.iter().filter(|m| !m.validate(data)).count() == 0,
            Self::Any(matchers) => matchers.iter().filter(|m| m.validate(data)).count() != 0,
        }
    }
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct ManagementKey {
    algorithm: Algorithm,
    key: String,
}

fn default_app_pin() -> String {
    "313233343536FFFF".into()
}

fn default_puk() -> String {
    "3132333435363738".into()
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
enum IoCmd {
    IoData {
        input: String,
        #[serde(default)]
        output: OutputMatcher,
        #[serde(default)]
        expected_status: Status,
    },
    GetData {
        input: String,
        #[serde(default)]
        output: OutputMatcher,
        #[serde(default)]
        expected_status: Status,
    },
    PutData {
        input: String,
        #[serde(default)]
        output: OutputMatcher,
        #[serde(default)]
        expected_status: Status,
    },
    VerifyApplicationPin {
        #[serde(default = "default_app_pin")]
        pin: String,
        #[serde(default)]
        expected_status: Status,
    },
    VerifyGlobalPin {
        #[serde(default = "default_app_pin")]
        pin: String,
        #[serde(default)]
        expected_status: Status,
    },
    SetManagementKey {
        key: ManagementKey,
        #[serde(default)]
        expected_status: Status,
    },
    AuthenticateManagement {
        key: ManagementKey,
        mutual: bool,
        #[serde(default)]
        expected_status_challenge: Status,
        #[serde(default)]
        expected_status_response: Status,
    },
    ChangePin {
        #[serde(default = "default_app_pin")]
        old: String,
        new: String,
        #[serde(default)]
        expected_status: Status,
    },
    ChangePuk {
        #[serde(default = "default_puk")]
        old: String,
        new: String,
        #[serde(default)]
        expected_status: Status,
    },
    // Only works for 0x9A
    ImportRsaKey {
        p: String,
        q: String,
        e: String,
        #[serde(default)]
        expected_status: Status,
    },
    Sign {
        algo: u8,
        key_reference: u8,
        data: String,
        output: OutputMatcher,
        #[serde(default)]
        expected_status: Status,
    },
    Select,
    Reset {
        #[serde(default)]
        expected_status: Status,
    },
    ResetRetryCounter {
        #[serde(default)]
        expected_status: Status,
        puk: String,
        new_pin: String,
    },
    GetMetadata {
        key_reference: u8,
        output: OutputMatcher,
        #[serde(default)]
        expected_status: Status,
    },
    GenerateAllKeys {
        algorithm: Algorithm,
        #[serde(default)]
        limited: bool,
    },
    CheckAllMetadata {
        algorithm: Algorithm,
        #[serde(default)]
        expect_no_public_keys: bool,
        #[serde(default)]
        limited: bool,
    },
    GenerateKey {
        key_reference: u8,
        algorithm: Algorithm,
        output: OutputMatcher,

        #[serde(default)]
        expected_status: Status,
    },
}

const MATCH_EMPTY: OutputMatcher = OutputMatcher::Len(0);
const MATCH_ANY: OutputMatcher = OutputMatcher::All(Cow::Borrowed(&[]));

const ASYMMETRIC_KEYS: [KeyReference; 23] = [
    // KeyReference::PivAuthentication,
    KeyReference::DigitalSignature,
    KeyReference::KeyManagement,
    KeyReference::CardAuthentication,
    KeyReference::Retired01,
    KeyReference::Retired02,
    KeyReference::Retired03,
    KeyReference::Retired04,
    KeyReference::Retired05,
    KeyReference::Retired06,
    KeyReference::Retired07,
    KeyReference::Retired08,
    KeyReference::Retired09,
    KeyReference::Retired10,
    KeyReference::Retired11,
    KeyReference::Retired12,
    KeyReference::Retired13,
    KeyReference::Retired14,
    KeyReference::Retired15,
    KeyReference::Retired16,
    KeyReference::Retired17,
    KeyReference::Retired18,
    KeyReference::Retired19,
    KeyReference::Retired20,
];

/// Limited subset of keys onto which some "all_keys" operations are run
/// to prevent filling up entirely the filesystem
static REDUCED_ASYMMETRIC_KEYS: LazyLock<Vec<KeyReference>> = LazyLock::new(|| {
    const REDUCED_KEYS_COUNT: usize = 10;
    let mut keys = ASYMMETRIC_KEYS.as_slice().to_owned();
    keys.shuffle(&mut rng());
    Vec::from(&keys[..REDUCED_KEYS_COUNT])
});

fn asymmetric_keys(limited: bool) -> &'static [KeyReference] {
    match limited {
        false => &ASYMMETRIC_KEYS,
        true => &REDUCED_ASYMMETRIC_KEYS,
    }
}

impl IoCmd {
    fn run(&self, card: &mut setup::Piv) {
        println!("Running {self:?}");
        match self {
            Self::IoData {
                input,
                output,
                expected_status,
            } => Self::run_iodata(input, output, *expected_status, card),
            Self::GetData {
                input,
                output,
                expected_status,
            } => Self::run_get_data(input, output, *expected_status, card),
            Self::PutData {
                input,
                output,
                expected_status,
            } => Self::run_put_data(input, output, *expected_status, card),
            Self::VerifyApplicationPin {
                pin,
                expected_status,
            } => Self::run_verify_application_pin(pin, *expected_status, card),
            Self::VerifyGlobalPin {
                pin,
                expected_status,
            } => Self::run_verify_global_pin(pin, *expected_status, card),
            Self::AuthenticateManagement {
                key,
                mutual: false,
                expected_status_challenge,
                expected_status_response,
            } => Self::run_authenticate_management_single(
                key.algorithm,
                &key.key,
                *expected_status_challenge,
                *expected_status_response,
                card,
            ),
            Self::AuthenticateManagement {
                key,
                mutual: true,
                expected_status_challenge,
                expected_status_response,
            } => Self::run_authenticate_management_mutual(
                key.algorithm,
                &key.key,
                *expected_status_challenge,
                *expected_status_response,
                card,
            ),
            Self::SetManagementKey {
                key,
                expected_status,
            } => Self::run_set_administration_key(key.algorithm, &key.key, *expected_status, card),
            Self::ChangePin {
                old,
                new,
                expected_status,
            } => Self::run_change_pin(old, new, *expected_status, card),
            Self::ChangePuk {
                old,
                new,
                expected_status,
            } => Self::run_change_puk(old, new, *expected_status, card),
            Self::ImportRsaKey {
                p,
                q,
                e,
                expected_status,
            } => Self::run_import_rsa_key(p, q, e, *expected_status, card),
            Self::Sign {
                algo,
                key_reference,
                data,
                output,
                expected_status,
            } => Self::run_sign(*algo, *key_reference, data, output, *expected_status, card),
            Self::Select => Self::run_select(card),
            Self::Reset { expected_status } => Self::run_reset(*expected_status, card),
            Self::ResetRetryCounter {
                expected_status,
                puk,
                new_pin,
            } => Self::run_reset_retry_counter(*expected_status, puk, new_pin, card),
            Self::GetMetadata {
                key_reference,
                output,
                expected_status,
            } => Self::run_get_metadata(*key_reference, output, *expected_status, card),
            Self::GenerateKey {
                key_reference,
                algorithm,
                output,
                expected_status,
            } => Self::run_generate_key(*key_reference, *algorithm, output, *expected_status, card),
            Self::GenerateAllKeys { algorithm, limited } => {
                Self::run_generate_all_keys(*algorithm, *limited, card)
            }
            Self::CheckAllMetadata {
                algorithm,
                limited,
                expect_no_public_keys,
            } => Self::run_check_all_metadata(*algorithm, *limited, *expect_no_public_keys, card),
        }
    }
    fn run_generate_key(
        key_reference: u8,
        algorithm: Algorithm,
        output: &OutputMatcher,
        expected_status: Status,
        card: &mut setup::Piv,
    ) {
        use iso7816::{command::DataStream, tlv::Tlv};
        let data = Tlv::new(
            0xACu8.into(),
            Tlv::new(
                0x80u8.into(),
                match algorithm {
                    Algorithm::Rsa2048 => [0x07u8],
                    Algorithm::P256 => [0x11],
                    Algorithm::P384 => [0x14],
                    _ => todo!(),
                },
            ),
        );
        let mut buf = Vec::new();
        data.to_writer(&mut buf).unwrap();
        Self::run_bytes(
            &build_command(0, 0x47, 0, key_reference, &buf, 00),
            output,
            expected_status,
            card,
        );
    }

    fn run_check_all_metadata(
        algorithm: Algorithm,
        limited: bool,
        expect_no_public_key: bool,
        card: &mut setup::Piv,
    ) {
        let public_key_len = match algorithm {
            Algorithm::Rsa2048 => 274,
            Algorithm::P256 => 72,
            Algorithm::P384 => 104,
            _ => todo!(),
        };

        let algo = match algorithm {
            Algorithm::Rsa2048 => "07",
            Algorithm::P256 => "11",
            Algorithm::P384 => "14",
            _ => todo!(),
        };

        let card_auth_matcher: Cow<[OutputMatcher]> = Cow::Owned(vec![
            OutputMatcher::StartsWith(Cow::Owned(format!("01 01 {algo} 02 02 "))),
            OutputMatcher::Len(public_key_len + 7),
        ]);
        let card_other_matcher: Cow<[OutputMatcher]> = Cow::Owned(vec![
            OutputMatcher::StartsWith(Cow::Owned(format!("01 01 {algo} 02 02 "))),
            match expect_no_public_key {
                true => OutputMatcher::Len(7),
                false => OutputMatcher::Len(public_key_len + 7),
            },
        ]);

        for key in asymmetric_keys(limited) {
            let output = match key {
                KeyReference::CardAuthentication => &OutputMatcher::All(card_auth_matcher.clone()),
                _ => &OutputMatcher::All(card_other_matcher.clone()),
            };
            println!("Checking {key:?}, {output:?}");
            Self::run_get_metadata(*key as u8, output, Status::Success, card);
        }
    }
    fn run_generate_all_keys(algorithm: Algorithm, limited: bool, card: &mut setup::Piv) {
        let expected_len = match algorithm {
            Algorithm::Rsa2048 => 270,
            Algorithm::P256 => 70,
            Algorithm::P384 => 102,
            _ => todo!(),
        };

        for key in asymmetric_keys(limited) {
            println!("Generating key: {key:?}");
            Self::run_generate_key(
                *key as u8,
                algorithm,
                &OutputMatcher::Len(expected_len),
                Status::Success,
                card,
            );
        }
    }

    fn run_get_metadata(
        key_reference: u8,
        output: &OutputMatcher,
        expected_status: Status,
        card: &mut setup::Piv,
    ) {
        Self::run_bytes(
            &build_command(0x00, 0xF7, 0x00, key_reference, &[], 0xFF),
            output,
            expected_status,
            card,
        );
    }

    fn run_sign(
        algo: u8,
        key_ref: u8,
        data: &str,
        output: &OutputMatcher,
        expected_status: Status,
        card: &mut setup::Piv,
    ) {
        let data = parse_hex(data);
        let data_intermediary: Vec<u8> = [tlv(&[0x81], &data), tlv(&[0x82], &[])]
            .into_iter()
            .flatten()
            .collect();
        let data = tlv(&[0x7C], &data_intermediary);
        Self::run_bytes(
            &build_command(0x00, 0x87, algo, key_ref, &data, 0xFF),
            output,
            expected_status,
            card,
        );
    }
    fn run_import_rsa_key(
        p: &str,
        q: &str,
        e: &str,
        expected_status: Status,
        card: &mut setup::Piv,
    ) {
        let p = parse_hex(p);
        let q = parse_hex(q);
        let e = parse_hex(e);
        let data: Vec<u8> = [tlv(&[0x01], &p), tlv(&[0x02], &q), tlv(&[0x03], &e)]
            .into_iter()
            .flatten()
            .collect();
        let algo = match p.len() {
            128 => 0x07,
            192 => 0x05,
            256 => 0x16,
            _ => panic!("Invalid RSA key size"),
        };
        Self::run_bytes(
            &build_command(0x00, 0xFE, algo, 0x9A, &data, 0),
            &MATCH_EMPTY,
            expected_status,
            card,
        );
    }

    fn run_set_administration_key(
        alg: Algorithm,
        key: &str,
        expected_status: Status,
        card: &mut setup::Piv,
    ) {
        let mut key_data = parse_hex(key);
        let mut data = vec![alg as u8, 0x9b, key_data.len() as u8];
        data.append(&mut key_data);

        Self::run_bytes(
            &build_command(0x00, 0xff, 0xff, 0xff, &data, 0),
            &MATCH_ANY,
            expected_status,
            card,
        );
    }

    fn run_bytes(
        input: &[u8],
        output: &OutputMatcher,
        expected_status: Status,
        card: &mut setup::Piv,
    ) -> heapless::Vec<u8, 1024> {
        println!("Command: {input:02x?}");
        let mut rep: heapless::Vec<u8, 1024> = heapless::Vec::new();
        let cmd: iso7816::Command<{ setup::COMMAND_SIZE }> = iso7816::Command::try_from(input)
            .unwrap_or_else(|err| {
                panic!("Bad command: {err:?}, for command: {}", hex::encode(input))
            });
        let status: Status = card
            .respond(cmd.as_view(), &mut rep)
            .err()
            .map(Into::into)
            .unwrap_or_default();

        println!(
            "Output({}): {:?}\nStatus: {status:?}",
            rep.len(),
            hex::encode(&rep)
        );

        if !output.validate(&rep) {
            panic!(
                "Bad output. Expected\n{output:02x?}, got\n{:02x?}",
                hex::encode(&rep)
            );
        }
        if status != expected_status {
            panic!("Bad status. Expected {expected_status:?}, got {status:?}");
        }
        rep
    }

    fn run_iodata(
        input: &str,
        output: &OutputMatcher,
        expected_status: Status,
        card: &mut setup::Piv,
    ) {
        Self::run_bytes(&parse_hex(input), output, expected_status, card);
    }

    fn run_get_data(
        input: &str,
        output: &OutputMatcher,
        expected_status: Status,
        card: &mut setup::Piv,
    ) {
        Self::run_bytes(
            &build_command(0x00, 0xCB, 0x3F, 0xFF, &parse_hex(input), 0),
            output,
            expected_status,
            card,
        );
    }

    fn run_put_data(
        input: &str,
        output: &OutputMatcher,
        expected_status: Status,
        card: &mut setup::Piv,
    ) {
        Self::run_bytes(
            &build_command(0x00, 0xDB, 0x3F, 0xFF, &parse_hex(input), 0),
            output,
            expected_status,
            card,
        );
    }

    fn run_authenticate_management_single(
        alg: Algorithm,
        key: &str,
        expected_status_challenge: Status,
        expected_status_response: Status,
        card: &mut setup::Piv,
    ) {
        use aes::Aes256Enc;
        use des::{cipher::KeyInit, TdesEde3};
        let command = build_command(0x00, 0x87, alg as u8, 0x9B, &hex!("7C 02 81 00"), 0);
        let mut res = Self::run_bytes(&command, &MATCH_ANY, expected_status_challenge, card);
        let key = parse_hex(key);
        if expected_status_challenge != Status::Success {
            return;
        }

        assert_eq_hex!(
            res[..4],
            [
                0x7C,
                alg.challenge_len() as u8 + 2,
                0x81,
                alg.challenge_len() as u8
            ]
        );
        // Remove header
        let challenge = &mut res[4..];
        assert_eq_hex!(challenge.len(), alg.challenge_len());
        match alg {
            Algorithm::Tdes => {
                let cipher = TdesEde3::new(Array::slice_as_array(&key).unwrap());
                cipher.encrypt_block(Array::slice_as_mut_array(challenge).unwrap());
            }
            Algorithm::Aes256 => {
                let cipher = Aes256Enc::new(Array::slice_as_array(&key).unwrap());
                cipher.encrypt_block(Array::slice_as_mut_array(challenge).unwrap());
            }
            _ => panic!(),
        }
        let second_data = tlv(&[0x7C], &tlv(&[0x82], challenge));
        let command = build_command(0x00, 0x87, alg as u8, 0x9B, &second_data, 0);
        Self::run_bytes(&command, &MATCH_ANY, expected_status_response, card);
    }

    fn run_authenticate_management_mutual(
        alg: Algorithm,
        key: &str,
        expected_status_challenge: Status,
        expected_status_response: Status,
        card: &mut setup::Piv,
    ) {
        use aes::Aes256Dec;
        use des::{cipher::KeyInit, TdesEde3};
        use rand::Rng;
        let command = build_command(0x00, 0x87, alg as u8, 0x9B, &hex!("7C 02 80 00"), 0);
        let mut res = Self::run_bytes(&command, &MATCH_ANY, expected_status_challenge, card);
        let key = parse_hex(key);
        if expected_status_challenge != Status::Success {
            return;
        }

        assert_eq_hex!(
            res[..4],
            [
                0x7C,
                alg.challenge_len() as u8 + 2,
                0x80,
                alg.challenge_len() as u8
            ]
        );
        // Remove header
        let challenge = &mut res[4..];
        assert_eq_hex!(challenge.len(), alg.challenge_len());
        match alg {
            Algorithm::Tdes => {
                let cipher = TdesEde3::new(Array::slice_as_array(&key).unwrap());
                cipher.decrypt_block(Array::slice_as_mut_array(challenge).unwrap());
            }
            Algorithm::Aes256 => {
                let cipher = Aes256Dec::new(Array::slice_as_array(&key).unwrap());
                cipher.decrypt_block(Array::slice_as_mut_array(challenge).unwrap());
            }
            _ => panic!(),
        }
        let mut random_challenge = vec![0; alg.challenge_len()];
        rng().fill_bytes(&mut random_challenge);
        let challenge_and_random: Vec<u8> =
            [tlv(&[0x80], challenge), tlv(&[0x81], &random_challenge)]
                .into_iter()
                .flatten()
                .collect();
        let second_data = tlv(&[0x7C], &challenge_and_random);
        let command = build_command(0x00, 0x87, alg as u8, 0x9B, &second_data, 0);
        let mut res = Self::run_bytes(&command, &MATCH_ANY, expected_status_response, card);
        if expected_status_response != Status::Success {
            return;
        }
        assert_eq_hex!(
            res[..4],
            [
                0x7C,
                alg.challenge_len() as u8 + 2,
                0x82,
                alg.challenge_len() as u8
            ]
        );
        // Remove header
        let response_challenge = &mut res[4..];
        assert_eq_hex!(response_challenge.len(), alg.challenge_len());
        match alg {
            Algorithm::Tdes => {
                let cipher = TdesEde3::new(Array::slice_as_array(&key).unwrap());
                cipher.decrypt_block(Array::slice_as_mut_array(response_challenge).unwrap());
            }
            Algorithm::Aes256 => {
                let cipher = Aes256Dec::new(Array::slice_as_array(&key).unwrap());
                cipher.decrypt_block(Array::slice_as_mut_array(response_challenge).unwrap());
            }
            _ => panic!(),
        }
        assert_eq_hex!(response_challenge, random_challenge);
    }

    fn run_verify_application_pin(pin: &str, expected_status: Status, card: &mut setup::Piv) {
        Self::run_bytes(
            &build_command(0x00, 0x20, 0x00, 0x80, &parse_hex(pin), 0),
            &MATCH_EMPTY,
            expected_status,
            card,
        );
    }

    fn run_verify_global_pin(pin: &str, expected_status: Status, card: &mut setup::Piv) {
        Self::run_bytes(
            &build_command(0x00, 0x20, 0x00, 0x00, &parse_hex(pin), 0),
            &MATCH_EMPTY,
            expected_status,
            card,
        );
    }

    fn run_select(card: &mut setup::Piv) {
        let matcher = OutputMatcher::Bytes(Cow::Borrowed(&hex!(
            "61 69" // Card application property template
                "4f 06 000010000100" // Application identifier
                "50 0c 4e6974726f6b657920504956" // Application label = b\"Nitrokey PIV\"

                // URL = b\"https://github.com/Nitrokey/piv-authenticator\"
                "5f50 2d 68747470733a2f2f6769746875622e636f6d2f4e6974726f6b65792f7069762d61757468656e74696361746f72"
                // Cryptographic Algorithm Identifier Template
                "ac 18"
                    "80 01 03" // TDES - ECB
                    "80 01 0c" // AES256 - ECB
                    "80 01 11" // P-256
                    "80 01 07" // RSA 2048
                    "80 01 05" // RSA 3072
                    "80 01 16" // RSA 4096
                    "80 01 14" // P384
                    "06 01 00"
                // Coexistent Tag Allocation Authority Template
                "79 07"
                    "4f 05 a000000308"
        )));
        Self::run_bytes(
            &hex!("00 A4 04 00 0B A000000308000010000100 00"),
            &matcher,
            Status::Success,
            card,
        );
    }
    fn run_reset(expected_status: Status, card: &mut setup::Piv) {
        Self::run_bytes(&hex!("00 FB 00 00"), &MATCH_EMPTY, expected_status, card);
    }

    fn run_reset_retry_counter(
        expected_status: Status,
        puk: &str,
        new_pin: &str,
        card: &mut setup::Piv,
    ) {
        let data = parse_hex(&format!("{puk}{new_pin}"));
        Self::run_bytes(
            &build_command(0, 0x2C, 0x00, 0x80, &data, 0x00),
            &MATCH_EMPTY,
            expected_status,
            card,
        );
    }

    fn run_change_pin(old: &str, new: &str, status: Status, card: &mut setup::Piv) {
        let command = parse_hex(&format!("{old}{new}"));
        Self::run_bytes(
            &build_command(0, 0x24, 0x00, 0x80, &command, 0x00),
            &MATCH_EMPTY,
            status,
            card,
        );
    }
    fn run_change_puk(old: &str, new: &str, status: Status, card: &mut setup::Piv) {
        let command = parse_hex(&format!("{old}{new}"));
        Self::run_bytes(
            &build_command(0, 0x24, 0x00, 0x81, &command, 0x00),
            &MATCH_EMPTY,
            status,
            card,
        );
    }
}

#[derive(Deserialize, Debug, PartialEq, Clone)]
enum UuidConfig {
    None,
    WithUuid(String),
    WithBoth(String),
}

impl Default for UuidConfig {
    fn default() -> Self {
        Self::WithBoth("00".repeat(16))
    }
}

impl UuidConfig {
    fn run_without_uuid(&self) -> bool {
        matches!(self, Self::None | Self::WithBoth(_))
    }

    fn run_with_uuid(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::WithUuid(s) | Self::WithBoth(s) => Some(s),
        }
    }
}

#[test_log::test]
fn command_response() {
    let data = std::fs::read_to_string("tests/command_response.ron").unwrap();
    let tests: Vec<IoTest> = ron::from_str(&data).unwrap();
    println!("REDUCED ASYMMETRIC KEYS: {:?}", REDUCED_ASYMMETRIC_KEYS);
    for t in tests {
        println!("\n\n===========================================================",);
        println!("Running {}", t.name);
        if t.uuid_config.run_without_uuid() {
            println!("Running {} without uuid", t.name);
            t.filesystem.with_tmpfile(|f| {
                setup::piv(f, setup::WITHOUT_UUID, |card| {
                    for io in &t.cmd_resp {
                        io.run(card);
                    }
                    card.deselect();
                });
            });
        }
        if let Some(uuid) = t.uuid_config.run_with_uuid() {
            println!("Running {} with uuid {uuid:?}", t.name);
            let uuid = (&*parse_hex(uuid)).try_into().unwrap();

            t.filesystem.with_tmpfile(|f| {
                setup::piv(
                    f,
                    piv_authenticator::Options::new()
                        .storage(Location::Internal)
                        .uuid(Some(uuid)),
                    |card| {
                        for io in &t.cmd_resp {
                            io.run(card);
                        }
                        card.deselect();
                    },
                );
            });
        }
    }
}
