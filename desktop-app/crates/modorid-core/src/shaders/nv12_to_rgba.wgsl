// Fullscreen NV12 (R8Unorm Y plane + Rg8Unorm interleaved UV plane) to RGBA shader.
// Uses ITU-R BT.709 limited-range (Y: 16..235, UV: 16..240) to full-range RGB conversion.

struct VertexOutput {
    @builtin(position) position: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@group(0) @binding(0)
var y_tex: texture_2d<f32>;

@group(0) @binding(1)
var uv_tex: texture_2d<f32>;

@group(0) @binding(2)
var linear_sampler: sampler;

@vertex
fn vs_main(@builtin(vertex_index) vertex_index: u32) -> VertexOutput {
    var out: VertexOutput;
    // Counter-clockwise fullscreen triangle covering [-1, 1] x [-1, 1] with top-left UV (0, 0).
    let x = f32(vertex_index & 2u);
    let y = f32((vertex_index << 1u) & 2u);
    out.position = vec4<f32>(x * 2.0 - 1.0, 1.0 - y * 2.0, 0.0, 1.0);
    out.uv = vec2<f32>(x, y);
    return out;
}

@fragment
fn fs_main(in: VertexOutput) -> @location(0) vec4<f32> {
    let y_sample = textureSample(y_tex, linear_sampler, in.uv).r;
    let uv_sample = textureSample(uv_tex, linear_sampler, in.uv).rg;

    let y = (y_sample - 16.0 / 255.0) * (255.0 / 219.0);
    let u = (uv_sample.x - 128.0 / 255.0) * (255.0 / 224.0);
    let v = (uv_sample.y - 128.0 / 255.0) * (255.0 / 224.0);

    let r = y + 1.5748 * v;
    let g = y - 0.187324 * u - 0.468124 * v;
    let b = y + 1.8556 * u;

    let rgb = clamp(vec3<f32>(r, g, b), vec3<f32>(0.0), vec3<f32>(1.0));
    return vec4<f32>(rgb, 1.0);
}
