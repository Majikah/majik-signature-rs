//! Experimental, non-stable image-stamp functionality.

pub mod core;
pub mod image_signature;

pub use image_signature::{
    DctMeta, ImageResult, ImageSignatureError, InspectResult, MajikImageSignature, PixelRowMeta,
    StampResult,
};
