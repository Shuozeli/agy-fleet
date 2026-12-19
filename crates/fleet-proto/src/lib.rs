#![allow(clippy::all)]

pub mod agyfleet {
    pub mod v1 {
        tonic::include_proto!("agyfleet.v1");
    }
}

pub use agyfleet::v1;
