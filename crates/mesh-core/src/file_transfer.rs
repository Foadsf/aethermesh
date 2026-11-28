use crate::wire::{Payload, FILE_CHUNK_BYTES};
use anyhow::{bail, Result};
use std::collections::HashMap;

/// Slices raw file bytes into content-addressed BLAKE3 `Payload::FileChunk` items.
pub fn chunk_file(file_name: &str, bytes: &[u8]) -> ([u8; 32], Vec<Payload>) {
    let file_hash = *blake3::hash(bytes).as_bytes();
    if bytes.is_empty() {
        return (
            file_hash,
            vec![Payload::FileChunk {
                file_hash,
                file_name: file_name.to_string(),
                chunk_index: 0,
                total_chunks: 1,
                data: Vec::new(),
            }],
        );
    }

    let chunks: Vec<&[u8]> = bytes.chunks(FILE_CHUNK_BYTES).collect();
    let total_chunks = chunks.len() as u32;
    let payloads = chunks
        .into_iter()
        .enumerate()
        .map(|(idx, data)| Payload::FileChunk {
            file_hash,
            file_name: file_name.to_string(),
            chunk_index: idx as u32,
            total_chunks,
            data: data.to_vec(),
        })
        .collect();

    (file_hash, payloads)
}

#[derive(Debug, Clone)]
pub struct CompletedFile {
    pub file_hash: [u8; 32],
    pub file_name: String,
    pub bytes: Vec<u8>,
}

struct PartialFile {
    file_name: String,
    total_chunks: u32,
    chunks: Vec<Option<Vec<u8>>>,
}

/// Resumable, content-addressed file reassembler verifying BLAKE3 integrity on completion.
#[derive(Default)]
pub struct FileReassembler {
    in_flight: HashMap<[u8; 32], PartialFile>,
}

impl FileReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_chunk(
        &mut self,
        file_hash: [u8; 32],
        file_name: &str,
        chunk_index: u32,
        total_chunks: u32,
        data: Vec<u8>,
    ) -> Result<Option<CompletedFile>> {
        if total_chunks == 0 || chunk_index >= total_chunks {
            bail!("invalid file chunk bounds: {chunk_index}/{total_chunks}");
        }

        let entry = self
            .in_flight
            .entry(file_hash)
            .or_insert_with(|| PartialFile {
                file_name: file_name.to_string(),
                total_chunks,
                chunks: vec![None; total_chunks as usize],
            });

        if entry.total_chunks != total_chunks {
            bail!("mismatched total_chunks for file transfer");
        }
        entry.chunks[chunk_index as usize] = Some(data);

        if entry.chunks.iter().all(Option::is_some) {
            let finished = self.in_flight.remove(&file_hash).unwrap();
            let mut bytes = Vec::new();
            for chunk in finished.chunks.into_iter().flatten() {
                bytes.extend_from_slice(&chunk);
            }
            let actual_hash = *blake3::hash(&bytes).as_bytes();
            if actual_hash != file_hash {
                bail!("BLAKE3 integrity check failed for {}", finished.file_name);
            }
            return Ok(Some(CompletedFile {
                file_hash,
                file_name: finished.file_name,
                bytes,
            }));
        }

        Ok(None)
    }

    pub fn missing_chunks(&self, file_hash: &[u8; 32]) -> Vec<u32> {
        match self.in_flight.get(file_hash) {
            Some(partial) => partial
                .chunks
                .iter()
                .enumerate()
                .filter_map(|(i, c)| c.is_none().then_some(i as u32))
                .collect(),
            None => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_and_reassemble_with_blake3_verification() {
        let original: Vec<u8> = (0..100_000).map(|i| (i % 253) as u8).collect();
        let (hash, chunks) = chunk_file("report.bin", &original);
        assert!(chunks.len() > 2);

        let mut reassembler = FileReassembler::new();
        let mut completed = None;
        for chunk in chunks.into_iter().rev() {
            if let Payload::FileChunk {
                file_hash,
                file_name,
                chunk_index,
                total_chunks,
                data,
            } = chunk
            {
                completed = reassembler
                    .push_chunk(file_hash, &file_name, chunk_index, total_chunks, data)
                    .unwrap();
            }
        }
        let file = completed.expect("file should be complete");
        assert_eq!(file.file_hash, hash);
        assert_eq!(file.file_name, "report.bin");
        assert_eq!(file.bytes, original);
    }
}
