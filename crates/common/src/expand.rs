const OPEN: &str = "${";
const CLOSE: char = '}';
const DEFAULT_SEP: &str = ":-";

pub fn env_in(text: &str) -> Result<String, String> {
    expand(text, |k| std::env::var(k).ok().filter(|v| !v.is_empty()))
}

pub fn expand(text: &str, get: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(OPEN) {
        out.push_str(&rest[..at]);
        let tail = &rest[at + OPEN.len()..];
        let end = tail.find(CLOSE).ok_or("unclosed ${ in config")?;
        let spec = &tail[..end];
        let (name, default) = match spec.split_once(DEFAULT_SEP) {
            Some((n, d)) => (n, Some(d)),
            None => (spec, None),
        };
        match get(name).or_else(|| default.map(str::to_string)) {
            Some(v) => out.push_str(&v),
            None => return Err(format!("config needs the environment variable {name}")),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(k: &str) -> Option<String> {
        (k == "RUN").then(|| "/data".to_string())
    }

    #[test]
    fn plain() {
        assert_eq!(expand("a = \"/x\"", env).unwrap(), "a = \"/x\"");
    }

    #[test]
    fn set() {
        assert_eq!(expand("p = \"${RUN}/c\"", env).unwrap(), "p = \"/data/c\"");
    }

    #[test]
    fn set_wins() {
        assert_eq!(expand("${RUN:-/d}", env).unwrap(), "/data");
    }

    #[test]
    fn default() {
        assert_eq!(expand("${NOPE:-/d}/c", env).unwrap(), "/d/c");
    }

    #[test]
    fn empty_default() {
        assert_eq!(expand("x${NOPE:-}y", env).unwrap(), "xy");
    }

    #[test]
    fn missing() {
        assert!(expand("${NOPE}", env).unwrap_err().contains("NOPE"));
    }

    #[test]
    fn unclosed() {
        assert!(expand("${RUN", env).is_err());
    }

    #[test]
    fn many() {
        assert_eq!(expand("${RUN}:${RUN}", env).unwrap(), "/data:/data");
    }
}
