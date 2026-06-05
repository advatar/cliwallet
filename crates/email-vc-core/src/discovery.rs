use url::Url;

pub fn well_known_url(issuer: &str, suffix: &str) -> String {
    let suffix = suffix.trim_matches('/');
    let issuer = issuer.trim_end_matches('/');
    let Ok(mut url) = Url::parse(issuer) else {
        return format!("{}/.well-known/{}", issuer, suffix);
    };

    let issuer_path = issuer_well_known_path(issuer);
    let path = match issuer_path.as_deref() {
        Some("") | None => format!("/.well-known/{suffix}"),
        Some(path) => format!("/.well-known/{suffix}/{path}"),
    };
    url.set_path(&path);
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

pub fn issuer_well_known_path(issuer: &str) -> Option<String> {
    let issuer = issuer.trim_end_matches('/');
    Url::parse(issuer)
        .ok()
        .map(|url| url.path().trim_matches('/').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known_url_for_host_issuer() {
        assert_eq!(
            well_known_url("https://issuer.example.com", "jwt-vc-issuer"),
            "https://issuer.example.com/.well-known/jwt-vc-issuer"
        );
    }

    #[test]
    fn well_known_url_inserts_before_issuer_path() {
        assert_eq!(
            well_known_url("https://issuer.example.com/tenant/1234", "jwt-vc-issuer"),
            "https://issuer.example.com/.well-known/jwt-vc-issuer/tenant/1234"
        );
    }
}
