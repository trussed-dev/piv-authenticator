use heapless::VecView;
use iso7816::command::DataStream;
use iso7816::tlv::{Tag, Tlv};
use iso7816::Status;
use trussed_core::{
    syscall,
    types::{KeyId, KeySerialization},
};

use crate::AsymmetricAlgorithms;

pub fn serialize_public_key(
    public_key: KeyId,
    algorithm: AsymmetricAlgorithms,
    client: &mut impl crate::Client,
    reply: &mut VecView<u8>,
    in_tag: Option<Tag>,
) -> Result<(), Status> {
    let mut serialize = |inner: &dyn DataStream<VecView<u8>>| {
        match in_tag {
            Some(in_tag) => Tlv::new(in_tag, inner).to_writer(reply),
            None => inner.to_writer(reply),
        }
        .map_err(|_| {
            error!("Buffer full");
            Status::NotEnoughMemory
        })
    };
    match algorithm {
        AsymmetricAlgorithms::P256 => {
            let serialized_key = syscall!(client.serialize_key(
                algorithm.key_mechanism(),
                public_key,
                KeySerialization::Raw
            ))
            .serialized_key;
            serialize(&Tlv::new(
                Tag::from_u16(0x7F49),
                Tlv::new(Tag::from_u8(0x86), ([0x4].as_slice(), &*serialized_key)),
            ))?;
        }
        AsymmetricAlgorithms::P384 => {
            let serialized_key = syscall!(client.serialize_key(
                algorithm.key_mechanism(),
                public_key,
                KeySerialization::Raw
            ))
            .serialized_key;
            serialize(&Tlv::new(
                Tag::from_u16(0x7F49),
                Tlv::new(Tag::from_u8(0x86), ([0x4].as_slice(), &*serialized_key)),
            ))?;
        }
        #[cfg(feature = "rsa")]
        AsymmetricAlgorithms::Rsa2048
        | AsymmetricAlgorithms::Rsa3072
        | AsymmetricAlgorithms::Rsa4096 => {
            use trussed_rsa_types::RsaPublicParts;
            let tmp = syscall!(client.serialize_key(
                algorithm.key_mechanism(),
                public_key,
                KeySerialization::RsaParts
            ))
            .serialized_key;
            let serialized = RsaPublicParts::deserialize(&tmp).map_err(|_err| {
                error!("Failed to parse RSA parts: {:?}", _err);
                Status::UnspecifiedNonpersistentExecutionError
            })?;
            serialize(&Tlv::new(
                Tag::from_u16(0x7F49),
                [
                    Tlv::new(Tag::from_u8(0x81), &serialized.n),
                    Tlv::new(Tag::from_u8(0x82), &serialized.e),
                ]
                .as_slice(),
            ))?;
        }
    }
    Ok(())
}
