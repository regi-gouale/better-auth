// Handles chunked cookie storage for large session data (> 4096 bytes)
const CHUNK_SIZE: usize = 3896; // 4096 - 200 for cookie overhead

pub struct SessionStore;

impl SessionStore {
    pub fn chunk(data: &str) -> Vec<(String, String)> {
        let bytes = data.as_bytes();
        if bytes.len() <= CHUNK_SIZE {
            return vec![(String::new(), data.to_string())];
        }
        let mut chunks = Vec::new();
        for (i, chunk) in bytes.chunks(CHUNK_SIZE).enumerate() {
            let chunk_str = String::from_utf8_lossy(chunk).to_string();
            chunks.push((i.to_string(), chunk_str));
        }
        chunks
    }

    pub fn join(chunks: &[(String, String)]) -> String {
        let mut sorted = chunks.to_vec();
        sorted.sort_by_key(|(k, _)| k.parse::<usize>().unwrap_or(0));
        sorted.into_iter().map(|(_, v)| v).collect()
    }
}
