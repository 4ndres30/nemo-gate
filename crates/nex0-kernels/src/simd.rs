//! Kernels SIMD (AVX2+FMA) para `nex0-kernels`.
//!
//! Este módulo implementa kernels de CPU optimizados con AVX2/FMA y sus
//! versiones escalares de respaldo. Todos los bloques `unsafe` son
//! mínimos y van acompañados de un comentario `// SAFETY: ...`.

#![allow(clippy::indexing_slicing)] // Los índices están acotados por invariantes verificadas.

/// Umbral mínimo de bytes para considerar offload a GPU.
/// Evita despertar la GTX 1650 Optimus en cargas chicas.
pub const GPU_MIN_BYTES: usize = 16 * 1024 * 1024;

/// Umbral mínimo de patrones para considerar offload a GPU.
pub const GPU_MIN_PATTERNS: usize = 64;

/// Tope estricto de VRAM utilizable en GTX 1650 Mobile 4 GiB (3.2 GiB).
pub const VRAM_LIMIT_BYTES: usize = 3_435_973_836;

/// Devuelve `true` solo si la carga justifica el uso de GPU.
pub fn should_use_gpu(bytes: usize, patterns: usize) -> bool {
    bytes >= GPU_MIN_BYTES && patterns >= GPU_MIN_PATTERNS
}

/// Versión escalar de conteo de saltos de línea (`\n`, byte `0x0A`).
pub(crate) fn count_newlines_scalar(buf: &[u8]) -> usize {
    let mut count = 0usize;
    let mut i = 0usize;
    while i < buf.len() {
        if buf[i] == b'\n' {
            count += 1;
        }
        i += 1;
    }
    count
}

/// Cuenta saltos de línea (`\n`, byte `0x0A`) en `buf` (AVX2 64B + cola escalar).
pub fn count_newlines(buf: &[u8]) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verificado en runtime.
            return unsafe { count_newlines_avx2(buf) };
        }
    }
    count_newlines_scalar(buf)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn count_newlines_avx2(buf: &[u8]) -> usize {
    const CHUNK: usize = 64;
    let newline = b'\n';
    let mut count = 0usize;
    let mut i = 0usize;

    while i + CHUNK <= buf.len() {
        // SAFETY: `i + CHUNK <= buf.len()`, ambos loads de 32B están dentro de límites.
        let (lo, hi) = unsafe {
            (
                std::arch::x86_64::_mm256_loadu_si256(buf.as_ptr().add(i) as *const _),
                std::arch::x86_64::_mm256_loadu_si256(buf.as_ptr().add(i + 32) as *const _),
            )
        };
        let cmp_lo = std::arch::x86_64::_mm256_cmpeq_epi8(
            lo,
            std::arch::x86_64::_mm256_set1_epi8(newline as i8),
        );
        let cmp_hi = std::arch::x86_64::_mm256_cmpeq_epi8(
            hi,
            std::arch::x86_64::_mm256_set1_epi8(newline as i8),
        );
        let mask_lo = std::arch::x86_64::_mm256_movemask_epi8(cmp_lo) as i32;
        let mask_hi = std::arch::x86_64::_mm256_movemask_epi8(cmp_hi) as i32;
        count += mask_lo.count_ones() as usize;
        count += mask_hi.count_ones() as usize;
        i += CHUNK;
    }

    count + count_newlines_scalar(&buf[i..])
}

/// Versión escalar de búsqueda de todas las ocurrencias de `needle`.
pub(crate) fn find_substring_all_scalar(
    haystack: &[u8],
    needle: &[u8],
    max_hits: usize,
) -> Vec<usize> {
    let mut hits: Vec<usize> = Vec::new();
    if needle.is_empty() || max_hits == 0 || needle.len() > haystack.len() {
        return hits;
    }
    let limit = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= limit {
        if &haystack[i..i + needle.len()] == needle {
            hits.push(i);
            if hits.len() >= max_hits {
                return hits;
            }
        }
        i += 1;
    }
    hits
}

/// Encuentra todas las ocurrencias de `needle` en `haystack`, hasta `max_hits`.
pub fn find_substring_all(haystack: &[u8], needle: &[u8], max_hits: usize) -> Vec<usize> {
    if needle.is_empty() || max_hits == 0 || needle.len() > haystack.len() {
        return Vec::new();
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verificado en runtime.
            return unsafe { find_substring_all_avx2(haystack, needle, max_hits) };
        }
    }

    find_substring_all_scalar(haystack, needle, max_hits)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn find_substring_all_avx2(
    haystack: &[u8],
    needle: &[u8],
    max_hits: usize,
) -> Vec<usize> {
    const CHUNK: usize = 64;
    let mut hits: Vec<usize> = Vec::new();
    let nlen = needle.len();
    let first = needle[0];
    let last = needle[nlen - 1];
    let first_vec = std::arch::x86_64::_mm256_set1_epi8(first as i8);
    let last_vec = std::arch::x86_64::_mm256_set1_epi8(last as i8);

    let limit = haystack.len() - nlen;
    let mut i = 0usize;

    while i + CHUNK + nlen - 1 <= haystack.len() && hits.len() < max_hits {
        // SAFETY: `i + CHUNK + nlen - 1 <= haystack.len()` cubre los 4 loads de 32B.
        let (lo, hi, last_lo, last_hi) = unsafe {
            (
                std::arch::x86_64::_mm256_loadu_si256(haystack.as_ptr().add(i) as *const _),
                std::arch::x86_64::_mm256_loadu_si256(haystack.as_ptr().add(i + 32) as *const _),
                std::arch::x86_64::_mm256_loadu_si256(
                    haystack.as_ptr().add(i + nlen - 1) as *const _,
                ),
                std::arch::x86_64::_mm256_loadu_si256(
                    haystack.as_ptr().add(i + 32 + nlen - 1) as *const _,
                ),
            )
        };
        let cmp_first_lo = std::arch::x86_64::_mm256_cmpeq_epi8(lo, first_vec);
        let cmp_last_lo = std::arch::x86_64::_mm256_cmpeq_epi8(last_lo, last_vec);
        let cmp_first_hi = std::arch::x86_64::_mm256_cmpeq_epi8(hi, first_vec);
        let cmp_last_hi = std::arch::x86_64::_mm256_cmpeq_epi8(last_hi, last_vec);

        let mask_lo = std::arch::x86_64::_mm256_movemask_epi8(
            std::arch::x86_64::_mm256_and_si256(cmp_first_lo, cmp_last_lo),
        ) as u32;
        let mask_hi = std::arch::x86_64::_mm256_movemask_epi8(
            std::arch::x86_64::_mm256_and_si256(cmp_first_hi, cmp_last_hi),
        ) as u32;

        let mut mask = mask_lo;
        while mask != 0 && hits.len() < max_hits {
            let k = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let pos = i + k;
            if pos <= limit && &haystack[pos..pos + nlen] == needle {
                hits.push(pos);
            }
        }

        let mut mask = mask_hi;
        while mask != 0 && hits.len() < max_hits {
            let k = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let pos = i + 32 + k;
            if pos <= limit && &haystack[pos..pos + nlen] == needle {
                hits.push(pos);
            }
        }

        i += CHUNK;
    }

    if hits.len() < max_hits {
        let remaining = &haystack[i..];
        let found = find_substring_all_scalar(remaining, needle, max_hits - hits.len());
        for pos in &found {
            hits.push(i + pos);
        }
    }

    hits
}

/// Convierte un offset de byte en `(línea_1_based, columna_1_based)`.
pub fn byte_offset_to_line_col(buf: &[u8], offset: usize) -> (usize, usize) {
    let effective = offset.min(buf.len());
    let lines_before = count_newlines(&buf[..effective]);
    let line = lines_before + 1;
    let line_start = buf[..effective]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |p| p + 1);
    let col = effective - line_start + 1;
    (line, col)
}

/// Producto punto `f64` escalar.
pub(crate) fn dot_product_f64_scalar(a: &[f64], b: &[f64]) -> f64 {
    let n = a.len().min(b.len());
    let mut acc = 0.0f64;
    let mut i = 0usize;
    while i < n {
        acc += a[i] * b[i];
        i += 1;
    }
    acc
}

/// Producto punto `f64` acelerado con AVX2+FMA (`_mm256_fmadd_pd`) y cola escalar.
pub fn dot_product_f64(a: &[f64], b: &[f64]) -> f64 {
    let n = a.len().min(b.len());
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("fma")
        {
            // SAFETY: AVX2 y FMA verificados en runtime.
            return unsafe { dot_product_f64_avx2_fma(&a[..n], &b[..n]) };
        }
    }
    dot_product_f64_scalar(&a[..n], &b[..n])
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2", enable = "fma")]
unsafe fn dot_product_f64_avx2_fma(a: &[f64], b: &[f64]) -> f64 {
    use std::arch::x86_64::*;
    let n = a.len();
    let mut acc0 = _mm256_setzero_pd();
    let mut acc1 = _mm256_setzero_pd();
    let mut i = 0usize;
    while i + 8 <= n {
        // SAFETY: `i + 8 <= n` garantiza 8 f64 válidos en `a` y `b`.
        let (va0, vb0, va1, vb1) = unsafe {
            (
                _mm256_loadu_pd(a.as_ptr().add(i)),
                _mm256_loadu_pd(b.as_ptr().add(i)),
                _mm256_loadu_pd(a.as_ptr().add(i + 4)),
                _mm256_loadu_pd(b.as_ptr().add(i + 4)),
            )
        };
        acc0 = _mm256_fmadd_pd(va0, vb0, acc0);
        acc1 = _mm256_fmadd_pd(va1, vb1, acc1);
        i += 8;
    }
    let acc = _mm256_add_pd(acc0, acc1);
    let mut lanes = [0.0f64; 4];
    // SAFETY: `lanes` tiene exactamente 4 elementos `f64` (256 bits).
    unsafe {
        _mm256_storeu_pd(lanes.as_mut_ptr(), acc);
    }
    let mut sum = lanes[0] + lanes[1] + lanes[2] + lanes[3];
    while i < n {
        sum += a[i] * b[i];
        i += 1;
    }
    sum
}

/// Norma L2 al cuadrado `sum(x_i^2)` acelerada con AVX2+FMA.
pub fn l2_norm_sq_f64(a: &[f64]) -> f64 {
    dot_product_f64(a, a)
}

/// Multiplicación de matrices `f64` en row-major con tiling L1 (bloque 32x32)
/// en orden `i-k-j` para localidad de caché y vectorización automática.
pub fn matmul_f64_tiled(
    a: &[f64],
    b: &[f64],
    rows_a: usize,
    cols_a: usize,
    cols_b: usize,
) -> Vec<f64> {
    const TILE: usize = 32;
    let mut c = vec![0.0f64; rows_a.saturating_mul(cols_b)];
    if a.len() < rows_a.saturating_mul(cols_a) || b.len() < cols_a.saturating_mul(cols_b) {
        return c;
    }
    let mut ii = 0usize;
    while ii < rows_a {
        let i_end = (ii + TILE).min(rows_a);
        let mut kk = 0usize;
        while kk < cols_a {
            let k_end = (kk + TILE).min(cols_a);
            let mut jj = 0usize;
            while jj < cols_b {
                let j_end = (jj + TILE).min(cols_b);
                for i in ii..i_end {
                    let row_a = i * cols_a;
                    let row_c = i * cols_b;
                    for k in kk..k_end {
                        let aik = a[row_a + k];
                        let row_b = k * cols_b;
                        for j in jj..j_end {
                            c[row_c + j] += aik * b[row_b + j];
                        }
                    }
                }
                jj += TILE;
            }
            kk += TILE;
        }
        ii += TILE;
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_newlines_avx2_matches_scalar() {
        let sizes: &[usize] = &[0, 1, 15, 31, 32, 33, 63, 64, 65, 257, 4097];
        for &size in sizes {
            let mut buf = Vec::with_capacity(size);
            for i in 0..size {
                buf.push(if i % 7 == 6 { b'\n' } else { b'a' });
            }
            assert_eq!(count_newlines(&buf), count_newlines_scalar(&buf));
        }
        assert_eq!(count_newlines(&vec![b'b'; 4097]), 0);
        assert_eq!(count_newlines(&vec![b'\n'; 4097]), 4097);
        assert_eq!(count_newlines(&[]), 0);
    }

    #[test]
    fn find_substring_all_avx2_matches_scalar() {
        let haystack_sizes: &[usize] = &[0, 1, 15, 31, 32, 33, 63, 64, 65, 257, 4097];
        for &hs in haystack_sizes {
            let mut haystack = Vec::with_capacity(hs);
            for i in 0..hs {
                haystack.push(if i % 13 == 12 { b'X' } else { b'a' });
            }
            let needle = b"X";
            assert_eq!(
                find_substring_all(&haystack, needle, usize::MAX),
                find_substring_all_scalar(&haystack, needle, usize::MAX)
            );
            assert_eq!(
                find_substring_all(&haystack, needle, 3),
                find_substring_all_scalar(&haystack, needle, 3)
            );
        }
    }

    #[test]
    fn byte_offset_to_line_col_basic() {
        let buf = b"abc\ndef\n";
        assert_eq!(byte_offset_to_line_col(buf, 0), (1, 1));
        assert_eq!(byte_offset_to_line_col(buf, 3), (1, 4));
        assert_eq!(byte_offset_to_line_col(buf, 4), (2, 1));
        assert_eq!(byte_offset_to_line_col(buf, 7), (2, 4));
        assert_eq!(byte_offset_to_line_col(buf, 8), (3, 1));
        assert_eq!(byte_offset_to_line_col(buf, 100), (3, 1));
        assert_eq!(byte_offset_to_line_col(&[], 0), (1, 1));
    }

    #[test]
    fn should_use_gpu_thresholds() {
        assert!(!should_use_gpu(0, 0));
        assert!(!should_use_gpu(GPU_MIN_BYTES - 1, GPU_MIN_PATTERNS));
        assert!(!should_use_gpu(GPU_MIN_BYTES, GPU_MIN_PATTERNS - 1));
        assert!(should_use_gpu(GPU_MIN_BYTES, GPU_MIN_PATTERNS));
    }

    #[test]
    fn dot_product_and_l2_norm_avx2_match_scalar() {
        for len in [0usize, 1, 3, 4, 7, 8, 15, 33, 257] {
            let a: Vec<f64> = (0..len).map(|i| (i as f64) * 0.5 - 3.0).collect();
            let b: Vec<f64> = (0..len).map(|i| (i as f64) * 0.25 + 1.0).collect();
            let got = dot_product_f64(&a, &b);
            let exp = dot_product_f64_scalar(&a, &b);
            assert!((got - exp).abs() < 1e-9, "dot mismatch len={len}: {got} vs {exp}");
            let got_l2 = l2_norm_sq_f64(&a);
            let exp_l2 = dot_product_f64_scalar(&a, &a);
            assert!((got_l2 - exp_l2).abs() < 1e-9);
        }
    }

    #[test]
    fn matmul_tiled_matches_naive() {
        let a = vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0]; // 2x3
        let b = vec![7.0, 8.0, 9.0, 10.0, 11.0, 12.0]; // 3x2
        let c = matmul_f64_tiled(&a, &b, 2, 3, 2);
        assert_eq!(c, vec![58.0, 64.0, 139.0, 154.0]);
    }
}
