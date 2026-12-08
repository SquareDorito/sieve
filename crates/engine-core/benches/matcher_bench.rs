use criterion::{Criterion, black_box, criterion_group, criterion_main};
use sieve_engine_core::{Engine, RequestContext, ResourceType};

const STARTER_RULES: &str = include_str!("../../../lists/starter-rules.txt");

fn build_synthetic_large_list(target_rules: usize) -> String {
    let mut out = String::with_capacity(target_rules * 36);
    out.push_str(STARTER_RULES);
    out.push('\n');
    for i in 0..target_rules {
        match i % 5 {
            0 => out.push_str(&format!("||adnode-{i}.adexchange-{}.example^$script,third-party\n", i % 97)),
            1 => out.push_str(&format!("||trk-{i}.metrics-{}.net^$image,third-party\n", i % 53)),
            2 => out.push_str(&format!("/promo/slot_{i}/banner.js$script\n")),
            3 => out.push_str(&format!("@@||safe-{i}.cdn-partner.org/lib.js$script\n")),
            _ => out.push_str(&format!("site-{i}.test##.sponsored-box-{i}\n")),
        }
    }
    out
}

fn bench_engine(c: &mut Criterion) {
    let starter_engine = Engine::from_filter_list(STARTER_RULES, 0);
    let starter_snapshot = starter_engine.to_snapshot_bytes().unwrap();

    let large_rules = build_synthetic_large_list(20_000);
    let large_engine = Engine::from_filter_list(&large_rules, 0);
    let large_snapshot = large_engine.to_snapshot_bytes().unwrap();

    let test_requests = [
        RequestContext {
            url: "https://googleads.g.doubleclick.net/pagead/ads?client=ca-pub-1234",
            source_url: "https://www.news-portal.test/article/1",
            resource_type: ResourceType::Script,
        },
        RequestContext {
            url: "https://cdn.publisher.test/static/main.bundle.js",
            source_url: "https://www.publisher.test/",
            resource_type: ResourceType::Script,
        },
        RequestContext {
            url: "https://engine.ad-delivery.net/loader.js",
            source_url: "https://www.publisher.test/",
            resource_type: ResourceType::Script,
        },
        RequestContext {
            url: "https://shop.test/product/42?fbclid=xyz987&ref=nav",
            source_url: "https://shop.test/",
            resource_type: ResourceType::Document,
        },
    ];

    c.bench_function("snapshot_load_starter", |b| {
        b.iter(|| {
            let eng = Engine::from_snapshot_bytes(black_box(&starter_snapshot), false).unwrap();
            black_box(eng)
        })
    });

    c.bench_function("snapshot_load_20k_rules", |b| {
        b.iter(|| {
            let eng = Engine::from_snapshot_bytes(black_box(&large_snapshot), false).unwrap();
            black_box(eng)
        })
    });

    c.bench_function("network_match_20k_rules", |b| {
        let mut idx = 0usize;
        b.iter(|| {
            let req = &test_requests[idx % test_requests.len()];
            idx = idx.wrapping_add(1);
            black_box(large_engine.match_request(black_box(req)))
        })
    });

    c.bench_function("cosmetic_lookup_20k_rules", |b| {
        b.iter(|| {
            black_box(large_engine.cosmetic_for_hostname(black_box("sub.videoplatform.test")))
        })
    });
}

criterion_group!(benches, bench_engine);
criterion_main!(benches);
