pub(crate) struct EmbeddedAsset {
    pub(crate) name: &'static str,
    pub(crate) bytes: &'static [u8],
}

include!(env!("TRACE_EMBEDDED_ASSETS_RS"));

pub(crate) fn host_preload_asset() -> &'static EmbeddedAsset {
    &HOST_PRELOAD_ASSET
}

pub(crate) fn android_staging_assets() -> &'static [EmbeddedAsset] {
    ANDROID_STAGING_ASSETS
}
