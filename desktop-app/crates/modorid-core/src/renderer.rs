//! Renderer configuration, headless `naga` WGSL validation, and optional `wgpu` pipeline builders.

/// Preferred swapchain presentation mode ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresentModePref {
    /// Prefer `Mailbox` for tear-free low latency, then `Immediate`, falling back to `Fifo`.
    MailboxOrImmediate,
    /// Prefer `Immediate` for minimum latency, then `Mailbox`, falling back to `Fifo`.
    Immediate,
    /// Force vsync (`Fifo`).
    Fifo,
}

/// Target surface color format preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetFormat {
    Bgra8UnormSrgb,
    Rgba8UnormSrgb,
    Bgra8Unorm,
    Rgba8Unorm,
}

/// Platform-agnostic desktop renderer configuration.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RendererConfig {
    pub vsync: bool,
    pub present_mode_preference: PresentModePref,
    pub target_format: TargetFormat,
    pub clear_color: [f64; 4],
}

impl RendererConfig {
    /// Low-latency mirroring defaults (`vsync: false`, `Mailbox` or `Immediate`, `Fifo` fallback).
    pub fn low_latency_default() -> Self {
        Self {
            vsync: false,
            present_mode_preference: PresentModePref::MailboxOrImmediate,
            target_format: TargetFormat::Bgra8UnormSrgb,
            clear_color: [0.0, 0.0, 0.0, 1.0],
        }
    }
}

/// WGSL source for converting NV12 (`R8Unorm` Y + `Rg8Unorm` UV) textures to RGBA.
pub const NV12_WGSL_SOURCE: &str = include_str!("shaders/nv12_to_rgba.wgsl");

/// Parses and validates [`NV12_WGSL_SOURCE`] headlessly with `naga` (no GPU required).
pub fn validate_nv12_shader() -> Result<(), String> {
    let module = naga::front::wgsl::parse_str(NV12_WGSL_SOURCE).map_err(|e| e.to_string())?;
    let mut validator = naga::valid::Validator::new(
        naga::valid::ValidationFlags::all(),
        naga::valid::Capabilities::empty(),
    );
    validator.validate(&module).map_err(|e| e.to_string())?;
    Ok(())
}

/// Optional `wgpu` surface and pipeline helpers targeting DX12/Vulkan/Metal/GL.
#[cfg(feature = "wgpu-renderer")]
pub mod gpu {
    use super::*;

    fn to_wgpu_format(format: TargetFormat) -> wgpu::TextureFormat {
        match format {
            TargetFormat::Bgra8UnormSrgb => wgpu::TextureFormat::Bgra8UnormSrgb,
            TargetFormat::Rgba8UnormSrgb => wgpu::TextureFormat::Rgba8UnormSrgb,
            TargetFormat::Bgra8Unorm => wgpu::TextureFormat::Bgra8Unorm,
            TargetFormat::Rgba8Unorm => wgpu::TextureFormat::Rgba8Unorm,
        }
    }

    /// Selects the lowest-latency supported present mode honoring `config.vsync` and preference.
    pub fn select_present_mode(
        pref: PresentModePref,
        vsync: bool,
        supported: &[wgpu::PresentMode],
    ) -> wgpu::PresentMode {
        if vsync || pref == PresentModePref::Fifo {
            return wgpu::PresentMode::Fifo;
        }
        let order: &[wgpu::PresentMode] = match pref {
            PresentModePref::MailboxOrImmediate => &[
                wgpu::PresentMode::Mailbox,
                wgpu::PresentMode::Immediate,
                wgpu::PresentMode::Fifo,
            ],
            PresentModePref::Immediate => &[
                wgpu::PresentMode::Immediate,
                wgpu::PresentMode::Mailbox,
                wgpu::PresentMode::Fifo,
            ],
            PresentModePref::Fifo => &[wgpu::PresentMode::Fifo],
        };
        order
            .iter()
            .copied()
            .find(|mode| supported.contains(mode))
            .unwrap_or(wgpu::PresentMode::Fifo)
    }

    /// Builds a [`wgpu::SurfaceConfiguration`] matching `config` and adapter surface capabilities.
    pub fn surface_config_for(
        config: &RendererConfig,
        caps: &wgpu::SurfaceCapabilities,
        width: u32,
        height: u32,
    ) -> wgpu::SurfaceConfiguration {
        let preferred = to_wgpu_format(config.target_format);
        let format = if caps.formats.contains(&preferred) {
            preferred
        } else {
            caps.formats.first().copied().unwrap_or(preferred)
        };
        let present_mode = select_present_mode(
            config.present_mode_preference,
            config.vsync,
            &caps.present_modes,
        );
        let alpha_mode = caps
            .alpha_modes
            .first()
            .copied()
            .unwrap_or(wgpu::CompositeAlphaMode::Auto);

        wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format,
            color_space: wgpu::SurfaceColorSpace::Auto,
            width: width.max(1),
            height: height.max(1),
            desired_maximum_frame_latency: 1,
            present_mode,
            alpha_mode,
            view_formats: Vec::new(),
        }
    }

    /// Creates the compiled `wgpu::ShaderModule` for the NV12-to-RGBA pipeline.
    pub fn create_nv12_shader_module(device: &wgpu::Device) -> wgpu::ShaderModule {
        device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("modorid-nv12-to-rgba"),
            source: wgpu::ShaderSource::Wgsl(NV12_WGSL_SOURCE.into()),
        })
    }

    /// Builds the bind group layout and pipeline layout matching `nv12_to_rgba.wgsl`.
    pub fn build_nv12_pipeline_layout(
        device: &wgpu::Device,
    ) -> (wgpu::BindGroupLayout, wgpu::PipelineLayout) {
        let bind_group_layout =
            device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
                label: Some("modorid-nv12-bgl"),
                entries: &[
                    wgpu::BindGroupLayoutEntry {
                        binding: 0,
                        visibility: wgpu::ShaderStages::FRAGMENT,
                        ty: wgpu::BindingType::Texture {
                            sample_type: wgpu::TextureSampleType::Float { filterable: true },
                            view_dimension: wgpu::TextureViewDimension::D2,
                            multisampled: false,
                        },
                        count: None,
                    },
                    wgpu::BindGroupLayoutEntry {
                        binding: 1,
                        visibility: wgpu::ShaderStages::FRAGMENT,
                        ty: wgpu::BindingType::Texture {
                            sample_type: wgpu::TextureSampleType::Float { filterable: true },
                            view_dimension: wgpu::TextureViewDimension::D2,
                            multisampled: false,
                        },
                        count: None,
                    },
                    wgpu::BindGroupLayoutEntry {
                        binding: 2,
                        visibility: wgpu::ShaderStages::FRAGMENT,
                        ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                        count: None,
                    },
                ],
            });

        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("modorid-nv12-pipeline-layout"),
            bind_group_layouts: &[Some(&bind_group_layout)],
            immediate_size: 0,
        });

        (bind_group_layout, pipeline_layout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nv12_wgsl_shader_validates_with_naga() {
        let result = validate_nv12_shader();
        assert!(result.is_ok(), "WGSL validation failed: {result:?}");
    }

    #[test]
    fn low_latency_default_config_matches_spec() {
        let cfg = RendererConfig::low_latency_default();
        assert!(!cfg.vsync);
        assert_eq!(
            cfg.present_mode_preference,
            PresentModePref::MailboxOrImmediate
        );
        assert_eq!(cfg.target_format, TargetFormat::Bgra8UnormSrgb);
        assert_eq!(cfg.clear_color, [0.0, 0.0, 0.0, 1.0]);
    }
}
