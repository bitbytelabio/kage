//! Live geo lookup for proxies — mirrors `geo_check_via` in the launcher.
//! Supports ip-api.com / ipapi.co / ipwho.is. SOCKS5 routes via `socks5h`
//! (DNS through the proxy); HTTP/HTTPS via the matching scheme.

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::proxy::{ParsedProxy, ProxyScheme};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GeoInfo {
    pub ip: String,
    pub country: String,
    /// ISO-3166 alpha-2.
    pub country_code: String,
    pub region: String,
    pub city: String,
    pub isp: String,
    /// IANA timezone.
    pub timezone: String,
    pub latitude: f64,
    pub longitude: f64,
    pub provider: String,
}

fn url_for(provider: &str) -> &'static str {
    match provider {
        "ipapi.co" => "https://ipapi.co/json/",
        "ipwho.is" => "https://ipwho.is/",
        _ => {
            "http://ip-api.com/json/?fields=status,message,query,country,countryCode,regionName,city,isp,timezone,lat,lon"
        }
    }
}

fn proxy_url_for(p: &ParsedProxy) -> String {
    let scheme = match p.scheme {
        ProxyScheme::Socks5 => "socks5h", // DNS via proxy
        ProxyScheme::Http => "http",
        ProxyScheme::Https => "https",
    };
    if p.username.is_empty() && p.password.is_empty() {
        format!("{scheme}://{}:{}", p.host, p.port)
    } else {
        format!(
            "{scheme}://{}:{}@{}:{}",
            crate::proxy::encode(&p.username),
            crate::proxy::encode(&p.password),
            p.host,
            p.port
        )
    }
}

fn parse_geo_response(provider: &str, body: &Value) -> Result<GeoInfo> {
    let s = |k: &str| {
        body.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let f = |k: &str| body.get(k).and_then(|v| v.as_f64()).unwrap_or(0.0);

    Ok(match provider {
        "ipapi.co" => {
            if body.get("error").and_then(Value::as_bool) == Some(true) {
                let reason = s("reason");
                let msg = s("message");
                let detail = match (reason.is_empty(), msg.is_empty()) {
                    (false, false) => format!("{reason}: {msg}"),
                    (false, true) => reason,
                    (true, false) => msg,
                    (true, true) => "request failed".to_string(),
                };
                return Err(anyhow!("ipapi.co: {detail}"));
            }
            GeoInfo {
                ip: s("ip"),
                country: s("country_name"),
                country_code: s("country_code"),
                region: s("region"),
                city: s("city"),
                isp: s("org"),
                timezone: s("timezone"),
                latitude: f("latitude"),
                longitude: f("longitude"),
                provider: provider.into(),
            }
        }
        "ipwho.is" => {
            if body.get("success").and_then(Value::as_bool) == Some(false) {
                let msg = s("message");
                let detail = if msg.is_empty() {
                    "request failed".to_string()
                } else {
                    msg
                };
                return Err(anyhow!("ipwho.is: {detail}"));
            }
            GeoInfo {
                ip: s("ip"),
                country: s("country"),
                country_code: s("country_code"),
                region: s("region"),
                city: s("city"),
                isp: body
                    .get("connection")
                    .and_then(|c| c.get("isp"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                timezone: body
                    .get("timezone")
                    .and_then(|t| t.get("id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                latitude: f("latitude"),
                longitude: f("longitude"),
                provider: provider.into(),
            }
        }
        // "ip-api.com" and any fallback provider (url_for routes unknown providers to ip-api.com).
        _ => {
            if s("status") == "fail" {
                return Err(anyhow!("ip-api.com: {}", s("message")));
            }
            GeoInfo {
                ip: s("query"),
                country: s("country"),
                country_code: s("countryCode"),
                region: s("regionName"),
                city: s("city"),
                isp: s("isp"),
                timezone: s("timezone"),
                latitude: f("lat"),
                longitude: f("lon"),
                provider: provider.into(),
            }
        }
    })
}

/// Probe the geo `proxy` exits at, or direct geo when `proxy` is `None`.
pub async fn geo_check_via(proxy: Option<&ParsedProxy>, provider: &str) -> Result<GeoInfo> {
    let provider = if provider.is_empty() {
        "ip-api.com"
    } else {
        provider
    };
    let url = url_for(provider);

    let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(8));
    if let Some(p) = proxy {
        let proxy_url = proxy_url_for(p);
        builder = builder.proxy(reqwest::Proxy::all(&proxy_url).context("bad proxy URL")?);
        // An https proxy: TLS to it checked as its probe checks it; the site keeps the public roots.
        builder = p.tls_for_reqwest(builder)?;
    } else {
        builder = builder.no_proxy();
    }

    let body: Value = builder
        .build()?
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    parse_geo_response(provider, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn proxy_url_percent_encodes_spaces_and_reserved_userinfo() {
        let p = ParsedProxy {
            scheme: ProxyScheme::Http,
            host: "[::1]".into(),
            port: 8080,
            username: "u 1&2".into(),
            password: "p a+s=s".into(),
        };
        assert_eq!(
            proxy_url_for(&p),
            "http://u%201%262:p%20a%2Bs%3Ds@[::1]:8080"
        );
        let s5 = ParsedProxy {
            scheme: ProxyScheme::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            username: String::new(),
            password: String::new(),
        };
        assert_eq!(proxy_url_for(&s5), "socks5h://127.0.0.1:1080");
    }

    #[test]
    fn parse_geo_response_checks_errors_for_every_provider() {
        let err = parse_geo_response(
            "ipapi.co",
            &json!({"error": true, "reason": "RateLimited", "message": "Too many requests"}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("ipapi.co"), "{err}");
        assert!(err.to_string().contains("RateLimited"), "{err}");

        let ok = parse_geo_response(
            "ipapi.co",
            &json!({
                "ip": "1.2.3.4",
                "country_name": "Japan",
                "country_code": "JP",
                "region": "Tokyo",
                "city": "Shibuya",
                "org": "ISP",
                "timezone": "Asia/Tokyo",
                "latitude": 35.6,
                "longitude": 139.7
            }),
        )
        .unwrap();
        assert_eq!(
            (ok.ip.as_str(), ok.country_code.as_str(), ok.isp.as_str()),
            ("1.2.3.4", "JP", "ISP")
        );

        let err = parse_geo_response(
            "ipwho.is",
            &json!({"success": false, "message": "You've hit the monthly limit"}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("ipwho.is"), "{err}");
        assert!(err.to_string().contains("monthly limit"), "{err}");

        let ok = parse_geo_response(
            "ipwho.is",
            &json!({
                "success": true,
                "ip": "5.6.7.8",
                "country": "Germany",
                "country_code": "DE",
                "region": "Berlin",
                "city": "Berlin",
                "connection": {"isp": "Hetzner"},
                "timezone": {"id": "Europe/Berlin"},
                "latitude": 52.5,
                "longitude": 13.4
            }),
        )
        .unwrap();
        assert_eq!(
            (
                ok.ip.as_str(),
                ok.isp.as_str(),
                ok.timezone.as_str(),
                ok.country_code.as_str()
            ),
            ("5.6.7.8", "Hetzner", "Europe/Berlin", "DE")
        );

        let err = parse_geo_response(
            "ip-api.com",
            &json!({"status": "fail", "message": "reserved range"}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("ip-api.com"), "{err}");

        // Unknown provider falls back to ip-api.com URL and must check fail + fill all fields.
        let err = parse_geo_response(
            "custom-provider",
            &json!({"status": "fail", "message": "quota"}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("quota"), "{err}");

        let ok = parse_geo_response(
            "custom-provider",
            &json!({
                "status": "success",
                "query": "9.9.9.9",
                "country": "United States",
                "countryCode": "US",
                "regionName": "California",
                "city": "San Jose",
                "isp": "Quad9",
                "timezone": "America/Los_Angeles",
                "lat": 37.3,
                "lon": -121.9
            }),
        )
        .unwrap();
        assert_eq!(
            (
                ok.ip.as_str(),
                ok.region.as_str(),
                ok.city.as_str(),
                ok.isp.as_str(),
                ok.timezone.as_str(),
                ok.provider.as_str(),
            ),
            (
                "9.9.9.9",
                "California",
                "San Jose",
                "Quad9",
                "America/Los_Angeles",
                "custom-provider",
            )
        );
        assert!((ok.latitude - 37.3).abs() < 1e-6);
        assert!((ok.longitude - (-121.9)).abs() < 1e-6);
    }
}
