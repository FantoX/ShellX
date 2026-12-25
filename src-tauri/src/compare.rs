use crate::{
    Result, prompt,
    remote::{Access, Reader},
};
use serde_json::{Value, json};
use std::path::PathBuf;

const LIMIT: usize = 256 * 1024;
const TOO_LARGE: &str = "Comparison supports text files up to 256 KB.";
const REGULAR: &str = "Choose a regular file to compare.";

pub enum Target {
    Remote(String),
    Local(PathBuf),
}

pub fn select(app: &tauri::AppHandle) -> Option<Target> {
    let title = "Choose a local file to compare";
    let found = prompt::pick(app, "compare.txt", title, prompt::Pick::File)?;
    found.into_iter().next().map(Target::Local)
}

async fn read_text(mut reader: Reader) -> Result<String> {
    let mut bytes = Vec::new();
    let mut buf = vec![0; 32 * 1024];
    while bytes.len() <= LIMIT {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    reader.close().await?;
    text(&bytes)
}

fn text(bytes: &[u8]) -> Result<String> {
    if bytes.len() > LIMIT {
        return Err(TOO_LARGE.into());
    }
    let value = std::str::from_utf8(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes))
        .map_err(|_| "Comparison requires UTF-8 text files.")?;
    if value.bytes().any(|b| matches!(b,0..=8|11|12|14..=31)) {
        return Err("Comparison requires text files.".into());
    }
    Ok(value.to_owned())
}

async fn remote(s: &Access, path: &str) -> Result<String> {
    let attrs = s.stat(path).await?;
    if attrs.permissions.unwrap_or_default() & 0o170000 != 0o100000 {
        return Err(REGULAR.into());
    }
    if attrs.size.is_some_and(|size| size > LIMIT as u64) {
        return Err(TOO_LARGE.into());
    }
    read_text(s.open(path).await?.0).await
}

pub async fn read(s: &Access, path: &str, target: Target) -> Result<Value> {
    let destination = async {
        match target {
            Target::Remote(name) => Ok((remote(s, &name).await?, name)),
            Target::Local(path) => {
                let name = path
                    .file_name()
                    .ok_or(REGULAR)?
                    .to_string_lossy()
                    .into_owned();
                let attrs = tokio::fs::metadata(&path).await?;
                if !attrs.is_file() {
                    return Err(REGULAR.into());
                }
                if attrs.len() > LIMIT as u64 {
                    return Err(TOO_LARGE.into());
                }
                let file = Reader::Local(tokio::fs::File::open(path).await?);
                Result::Ok((read_text(file).await?, name))
            }
        }
    };
    let (source, (target, name)) = tokio::try_join!(remote(s, path), destination)?;
    Ok(json!({"sourceText":source,"targetText":target,"targetName":name}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_only_small_text_files() {
        assert_eq!(text(b"\xef\xbb\xbfabc\r\n\t").unwrap(), "abc\r\n\t");
        assert!(text(&[0xff]).is_err());
        assert!(text(b"a\0").is_err());
        let bytes = vec![b'x'; LIMIT + 1];
        assert!(text(&bytes).is_err());
        assert!(text(&bytes[1..]).is_ok());
    }
}
