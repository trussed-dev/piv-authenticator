pub const COMMAND_SIZE: usize = 3072;

#[macro_export]
macro_rules! cmd {
    ($tt:tt) => {
        iso7816::Command::<3072>::try_from(&hex_literal::hex!($tt)).unwrap()
    };
}

use std::path::PathBuf;
use trussed_core::types::Location;

use dev_vpicc::virt::{with_fs_client, VirtClient};
use piv_authenticator::{Authenticator, Options};

pub type Piv<'a> = piv_authenticator::Authenticator<VirtClient<'a>>;

pub const WITHOUT_UUID: Options = Options::new().storage(Location::Internal);

pub fn piv<R>(filesystem: PathBuf, options: Options, test: impl FnOnce(&mut Piv<'_>) -> R) -> R {
    with_fs_client(filesystem, "piv", |client| {
        let mut piv_app = Authenticator::new(client, options);
        test(&mut piv_app)
    })
}
