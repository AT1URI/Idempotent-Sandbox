.PHONY: fmt lint test build bench ci

fmt:
	cd apps/runtime && cargo fmt --check

lint:
	cd apps/runtime && cargo clippy --all-targets --locked -- -D warnings

test:
	cd apps/runtime && cargo test --locked

build:
	cd apps/runtime && cargo build --release --locked

bench:
	cd apps/runtime && cargo run --release --locked --bin bench -- --iterations 120 --out ../../benchmarks

ci: fmt lint test
