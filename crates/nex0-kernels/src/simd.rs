//! Kernels SIMD (AVX2) para `nex0-kernels`.
//!
//! Este módulo implementa kernels de CPU optimizados con AVX2 y sus
//! versiones escalares de respaldo. Todos los bloques `unsafe` son
//! mínimos y van acompañados de un comentario `// SAFETY: ...`.

#![allow(clippy::indexing_slicing)] // Los índices están acotados por `len - needle.len()`.

/// Umbral mínimo de bytes para considerar offload a GPU.
///
/// Evita despertar la GTX 1650 Optimus en cargas chicas.
pub const GPU_MIN_BYTES: usize = 16 * 1024 * 1024;

/// Umbral mínimo de patrones para considerar offload a GPU.
pub const GPU_MIN_PATTERNS: usize = 64;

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

/// Cuenta saltos de línea (`\n`, byte `0x0A`) en `buf`.
///
/// Usa AVX2 en bloques de 64 bytes (2×32B, alineados a línea de caché L1)
/// con `_mm256_cmpeq_epi8` + `_mm256_movemask_epi8` + `.count_ones()`,
/// seguido de una cola escalar.
///
/// # Seguridad
///
/// La versión AVX2 está protegida por `#[cfg(target_arch = "x86_64")]`,
/// `#[target_feature(enable = "avx2")]` y una detección en tiempo de
/// ejecución con `std::arch::is_x86_feature_detected!("avx2")`.
pub fn count_newlines(buf: &[u8]) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verificado en runtime
            return unsafe { count_newlines_avx2(buf) };
        }
    }
    count_newlines_scalar(buf)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn count_newlines_avx2(buf: &[u8]) -> usize {
    const CHUNK: usize = 64; // 2 × 32B registros YMM, alineados a línea L1.
    let newline = b'\n';
    let mut count = 0usize;
    let mut i = 0usize;

    // Procesa bloques completos de 64 bytes.
    while i + CHUNK <= buf.len() {
        // SAFETY: `i + CHUNK <= buf.len()`, por lo que los dos punteros de 32B
        // están dentro de los límites del slice.
        let lo = std::arch::x86_64::_mm256_loadu_si256(buf.as_ptr().add(i) as *const _);
        // SAFETY: `i + 32 + 32 <= buf.len()`.
        let hi = std::arch::x86_64::_mm256_loadu_si256(
            buf.as_ptr().add(i + 32) as *const _,
        );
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

    // Cola escalar para el resto.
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
///
/// Devuelve `Vec::new()` cuando `needle.is_empty()`, `max_hits == 0` o
/// `needle.len() > haystack.len()`.
///
/// La versión AVX2 aplica un prefiltro vectorizado del primer y último byte
/// de `needle` (`_mm256_cmpeq_epi8` + `_mm256_and_si256` +
/// `_mm256_movemask_epi8`) e itera sobre los bits encendidos con
/// `mask.trailing_zeros()` y `mask &= mask - 1`, verificando el slice
/// completo en cada candidato y respetando `max_hits`.
pub fn find_substring_all(
    haystack: &[u8],
    needle: &[u8],
    max_hits: usize,
) -> Vec<usize> {
    if needle.is_empty() || max_hits == 0 || needle.len() > haystack.len() {
        return Vec::new();
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verificado en runtime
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
    let first_vec =
        std::arch::x86_64::_mm256_set1_epi8(first as i8);
    let last_vec =
        std::arch::x86_64::_mm256_set1_epi8(last as i8);

    // Posiciones de inicio candidatas: i ..= haystack.len() - nlen.
    let limit = haystack.len() - nlen;
    let mut i = 0usize;

    while i + CHUNK + nlen - 1 <= haystack.len() && hits.len() < max_hits {
        // SAFETY: `i + CHUNK + nlen - 1 <= haystack.len()` cubre los loads de
        // 32B en `i`, `i + 32`, `i + nlen - 1` e `i + 32 + nlen - 1`.
        let lo = std::arch::x86_64::_mm256_loadu_si256(
            haystack.as_ptr().add(i) as *const _,
        );
        let hi = std::arch::x86_64::_mm256_loadu_si256(
            haystack.as_ptr().add(i + 32) as *const _,
        );
        // `last_*` lee el byte final del patrón para cada inicio candidato:
        // para inicio `i + k`, el último byte está en `i + k + nlen - 1`.
        let last_lo = std::arch::x86_64::_mm256_loadu_si256(
            haystack.as_ptr().add(i + nlen - 1) as *const _,
        );
        let last_hi = std::arch::x86_64::_mm256_loadu_si256(
            haystack.as_ptr().add(i + 32 + nlen - 1) as *const _,
        );
        let cmp_first_lo = std::arch::x86_64::_mm256_cmpeq_epi8(lo, first_vec);
        let cmp_last_lo = std::arch::x86_64::_mm256_cmpeq_epi8(last_lo, last_vec);
        let cmp_first_hi = std::arch::x86_64::_mm256_cmpeq_epi8(hi, first_vec);
        let cmp_last_hi = std::arch::x86_64::_mm256_cmpeq_epi8(last_hi, last_vec);

        // Prefiltro de 2 bytes: primer byte == first AND último byte == last.
        let mask_lo = std::arch::x86_64::_mm256_movemask_epi8(
            std::arch::x86_64::_mm256_and_si256(cmp_first_lo, cmp_last_lo),
        ) as u32;
        let mask_hi = std::arch::x86_64::_mm256_movemask_epi8(
            std::arch::x86_64::_mm256_and_si256(cmp_first_hi, cmp_last_hi),
        ) as u32;

        // Procesa bits del bloque bajo (inicios i..i+32).
        let mut mask = mask_lo;
        while mask != 0 && hits.len() < max_hits {
            let k = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let pos = i + k;
            if pos <= limit && &haystack[pos..pos + nlen] == needle {
                hits.push(pos);
            }
        }

        // Procesa bits del bloque alto (inicios i+32..i+64).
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

    // Cola escalar para el resto.
    if hits.len() < max_hits {
        let remaining = &haystack[i..];
        // Usamos la lógica escalar sobre el resto, ajustando el offset.
        let found = find_substring_all_scalar(remaining, needle, max_hits - hits.len());
        for pos in &found {
            hits.push(i + pos);
        }
    }

    hits
}

/// Convierte un offset de byte en `(línea_1_based, columna_1_based)`.
///
/// Calcula la cantidad de saltos de línea antes del `offset` usando
/// `count_newlines` sobre `&buf[..offset.min(buf.len())]`.
pub fn byte_offset_to_line_col(buf: &[u8], offset: usize) -> (usize, usize) {
    let effective = offset.min(buf.len());
    let lines_before = count_newlines(&buf[..effective]);
    let line = lines_before + 1;

    // La columna es la distancia desde el inicio de la línea actual.
    let line_start =
        buf[..effective].iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
    let col = effective - line_start + 1;
    (line, col)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- count_newlines: AVX2 vs escalar en tamaños borde -----

    #[cfg(target_arch = "x86_64")]
    fn run_count_newlines_cases() {
        let sizes: &[usize] =
            &[0, 1, 15, 31, 32, 33, 63, 64, 65, 257, 4097];
        for &size in sizes {
            // Buffer con saltos de línea cada 7 bytes (patrón determinista).
            let mut buf = Vec::with_capacity(size);
            for i in 0..size {
                buf.push(if i % 7 == 6 { b'\n' } else { b'a' });
            }
            let expected = count_newlines_scalar(&buf);
            let actual = count_newlines(&buf);
            assert_eq!(
                actual, expected,
                "count_newlines mismatch at size {}",
                size
            );
        }

        // Buffer sin saltos de línea.
        let buf: Vec<u8> = vec![b'b'; 4097];
        assert_eq!(count_newlines(&buf), count_newlines_scalar(&buf));

        // Buffer todo saltos de línea.
        let buf: Vec<u8> = vec![b'\n'; 4097];
        assert_eq!(count_newlines(&buf), count_newlines_scalar(&buf));

        // Buffer vacío.
        assert_eq!(count_newlines(&[]), 0);
        assert_eq!(count_newlines_scalar(&[]), 0);
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn run_count_newlines_cases() {
        let sizes: &[usize] =
            &[0, 1, 15, 31, 32, 33, 63, 64, 65, 257, 4097];
        for &size in sizes {
            let mut buf = Vec::with_capacity(size);
            for i in 0..size {
                buf.push(if i % 7 == 6 { b'\n' } else { b'a' });
            }
            assert_eq!(count_newlines(&buf), count_newlines_scalar(&buf));
        }
    }

    #[test]
    fn count_newlines_avx2_matches_scalar() {
        run_count_newlines_cases();
    }

    // ----- find_substring_all: AVX2 vs escalar -----

    #[cfg(target_arch = "x86_64")]
    fn run_find_substring_cases() {
        let haystack_sizes: &[usize] =
            &[0, 1, 15, 31, 32, 33, 63, 64, 65, 257, 4097];
        for &hs in haystack_sizes {
            // Construye haystack con 'a' y un marcador 'X' cada 13 bytes.
            let mut haystack = Vec::with_capacity(hs);
            for i in 0..hs {
                haystack.push(if i % 13 == 12 { b'X' } else { b'a' });
            }

            // Patrón de 1 byte.
            let needle = b"X";
            let expected = find_substring_all_scalar(&haystack, needle, usize::MAX);
            let actual = find_substring_all(&haystack, needle, usize::MAX);
            assert_eq!(actual, expected, "1-byte pattern at hs {}", hs);

            // Patrón al borde de 32B ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaX" de 33 bytes).
            let needle32: Vec<u8> = (0..32).map(|_| b'a').collect();
            let expected =
                find_substring_all_scalar(&haystack, &needle32, usize::MAX);
            let actual = find_substring_all(&haystack, &needle32, usize::MAX);
            assert_eq!(actual, expected, "32-byte pattern at hs {}", hs);

            // Patrón ausente.
            let needle_missing = b"ZZZ";
            let expected = find_substring_all_scalar(
                &haystack,
                needle_missing,
                usize::MAX,
            );
            let actual =
                find_substring_all(&haystack, needle_missing, usize::MAX);
            assert_eq!(actual, expected, "missing pattern at hs {}", hs);

            // max_hits.
            let expected =
                find_substring_all_scalar(&haystack, needle, 3);
            let actual = find_substring_all(&haystack, needle, 3);
            assert_eq!(actual, expected, "max_hits=3 at hs {}", hs);
            assert!(actual.len() <= 3);

            // Casos límite de API.
            assert!(find_substring_all(&haystack, &[], 10).is_empty());
            assert!(find_substring_all(&haystack, needle, 0).is_empty());
            if hs > 0 {
                let long_needle: Vec<u8> = vec![b'a'; hs + 1];
                assert!(find_substring_all(&haystack, &long_needle, 10)
                    .is_empty());
            }
        }
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn run_find_substring_cases() {
        let haystack_sizes: &[usize] =
            &[0, 1, 15, 31, 32, 33, 63, 64, 65, 257, 4097];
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
        }
    }

    #[test]
    fn find_substring_all_avx2_matches_scalar() {
        run_find_substring_cases();
    }

    // ----- byte_offset_to_line_col -----

    #[test]
    fn byte_offset_to_line_col_basic() {
        let buf = b"abc\ndef\n";
        // Offsets: 0->(1,1), 3->(1,4), 4->(2,1), 7->(2,4), 8->(3,1)
        assert_eq!(byte_offset_to_line_col(buf, 0), (1, 1));
        assert_eq!(byte_offset_to_line_col(buf, 3), (1, 4));
        assert_eq!(byte_offset_to_line_col(buf, 4), (2, 1));
        assert_eq!(byte_offset_to_line_col(buf, 7), (2, 4));
        assert_eq!(byte_offset_to_line_col(buf, 8), (3, 1));
        // Offset más allá del final se clampea.
        assert_eq!(byte_offset_to_line_col(buf, 100), (3, 1));
        // Vacío.
        assert_eq!(byte_offset_to_line_col(&[], 0), (1, 1));
    }

    // ----- should_use_gpu -----

    #[test]
    fn should_use_gpu_thresholds() {
        assert!(!should_use_gpu(0, 0));
        assert!(!should_use_gpu(GPU_MIN_BYTES - 1, GPU_MIN_PATTERNS));
        assert!(!should_use_gpu(GPU_MIN_BYTES, GPU_MIN_PATTERNS - 1));
        assert!(should_use_gpu(GPU_MIN_BYTES, GPU_MIN_PATTERNS));
        assert!(should_use_gpu(GPU_MIN_BYTES + 1, GPU_MIN_PATTERNS + 1));
        assert!(!should_use_gpu(GPU_MIN_BYTES, 0));
        assert!(!should_use_gpu(0, GPU_MIN_PATTERNS));
    }
}
