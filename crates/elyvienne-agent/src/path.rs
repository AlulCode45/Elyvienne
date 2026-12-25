use crate::error::AgentError;
use std::path::{Path, PathBuf};

/// Resolves an HTTP request path to a canonical `.enc` file inside `storage_root`
/// and returns `(canonical_enc_path, normalized_resource_id)`.
pub fn resolve_enc_path(
    storage_root: &Path,
    request_path: &str,
) -> Result<(PathBuf, String), AgentError> {
    if request_path.contains('\0') || request_path.contains('\\') {
        return Err(AgentError::BadRequest("invalid characters in path"));
    }

    let trimmed = request_path.split('?').next().unwrap_or(request_path);
    let mut segments: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(AgentError::BadRequest("path traversal is forbidden"));
        }
        segments.push(seg);
    }

    if trimmed.ends_with('/') || segments.is_empty() {
        segments.push("index.html");
    }

    let normalized_resource_id = format!("/{}", segments.join("/"));
    let mut rel_path = PathBuf::new();
    for (idx, seg) in segments.iter().enumerate() {
        if idx == segments.len() - 1 {
            rel_path.push(format!("{seg}.enc"));
        } else {
            rel_path.push(seg);
        }
    }

    let canonical_root = storage_root
        .canonicalize()
        .map_err(|e| AgentError::Internal(format!("invalid storage root: {e}")))?;

    let candidate = canonical_root.join(&rel_path);
    let canonical_target = candidate.canonicalize().map_err(|_| AgentError::NotFound)?;

    if !canonical_target.starts_with(&canonical_root) {
        return Err(AgentError::BadRequest("path escapes storage root"));
    }

    let meta = std::fs::metadata(&canonical_target).map_err(|_| AgentError::NotFound)?;
    if !meta.is_file() {
        return Err(AgentError::NotFound);
    }

    Ok((canonical_target, normalized_resource_id))
}
