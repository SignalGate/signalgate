import { md5 } from '../utils/md5';
import type { GPUData, Detector } from '../types';

export class GPUDetector implements Detector {
  collect(): GPUData {
    const result: GPUData = {
      vendor: null, renderer: null, webgl_version: null,
      shading_language_version: null, max_texture_size: null,
      max_renderbuffer_size: null, max_viewport_dims: null,
      max_vertex_attribs: null, max_varying_vectors: null,
      max_vertex_uniform_vectors: null, max_fragment_uniform_vectors: null,
      max_vertex_texture_image_units: null, max_texture_image_units: null,
      max_combined_texture_image_units: null, aliased_line_width_range: null,
      aliased_point_size_range: null, max_anisotropy: null,
      supported_extensions: null, webgl2_supported: false, renderer_hash: null,
    };

    try {
      const canvas = document.createElement('canvas');
      const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
      if (!gl || !(gl instanceof WebGLRenderingContext)) return result;

      const debugInfo = gl.getExtension('WEBGL_debug_renderer_info');
      if (debugInfo) {
        result.vendor = gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL);
        result.renderer = gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL);
      }

      result.webgl_version = gl.getParameter(gl.VERSION);
      result.shading_language_version = gl.getParameter(gl.SHADING_LANGUAGE_VERSION);
      result.max_texture_size = gl.getParameter(gl.MAX_TEXTURE_SIZE);
      result.max_renderbuffer_size = gl.getParameter(gl.MAX_RENDERBUFFER_SIZE);
      result.max_viewport_dims = Array.from(gl.getParameter(gl.MAX_VIEWPORT_DIMS));
      result.max_vertex_attribs = gl.getParameter(gl.MAX_VERTEX_ATTRIBS);
      result.max_varying_vectors = gl.getParameter(gl.MAX_VARYING_VECTORS);
      result.max_vertex_uniform_vectors = gl.getParameter(gl.MAX_VERTEX_UNIFORM_VECTORS);
      result.max_fragment_uniform_vectors = gl.getParameter(gl.MAX_FRAGMENT_UNIFORM_VECTORS);
      result.max_vertex_texture_image_units = gl.getParameter(gl.MAX_VERTEX_TEXTURE_IMAGE_UNITS);
      result.max_texture_image_units = gl.getParameter(gl.MAX_TEXTURE_IMAGE_UNITS);
      result.max_combined_texture_image_units = gl.getParameter(gl.MAX_COMBINED_TEXTURE_IMAGE_UNITS);
      result.aliased_line_width_range = Array.from(gl.getParameter(gl.ALIASED_LINE_WIDTH_RANGE));
      result.aliased_point_size_range = Array.from(gl.getParameter(gl.ALIASED_POINT_SIZE_RANGE));

      const aniso = gl.getExtension('EXT_texture_filter_anisotropic') ||
                    gl.getExtension('WEBKIT_EXT_texture_filter_anisotropic') ||
                    gl.getExtension('MOZ_EXT_texture_filter_anisotropic');
      if (aniso) {
        result.max_anisotropy = gl.getParameter(aniso.MAX_TEXTURE_MAX_ANISOTROPY_EXT);
      }

      result.supported_extensions = gl.getSupportedExtensions();

      try {
        const gl2 = document.createElement('canvas').getContext('webgl2');
        result.webgl2_supported = !!gl2;
      } catch (_) { /* noop */ }

      const rendererString = [result.vendor, result.renderer, result.webgl_version,
        result.shading_language_version, result.max_texture_size].join('|');
      result.renderer_hash = md5(rendererString);
    } catch (err) {
      console.warn('[SignalGate] GPU detection error:', err);
    }

    return result;
  }
}
