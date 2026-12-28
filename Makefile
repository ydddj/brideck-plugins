.PHONY: vet test verify-json build clean

DIST_DIR ?= dist
PLUGIN_DIR := plugins/cert-expiry-watch
BINARY_NAME := cert-expiry-watch
LDFLAGS := -s -w

vet:
	@echo "==> go vet ($(PLUGIN_DIR))"
	@cd $(PLUGIN_DIR) && timeout 120 go vet ./...

test:
	@echo "==> go test -race ($(PLUGIN_DIR))"
	@cd $(PLUGIN_DIR) && timeout 180 go test -race -count=1 -timeout 120s ./...

define VERIFY_JSON_SCRIPT
import json, re

id_re = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$$")
valid_types = {"string", "secret", "bool", "number", "select"}
paths = [
    "plugins/cert-expiry-watch/plugin.json",
    "plugins/cert-expiry-watch/plugin.command.json",
]

for path in paths:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    assert id_re.match(data["id"]), f"invalid id in {path}"
    assert data["api_version"] == 1, f"invalid api_version in {path}"
    assert data["runtime"] in ("http", "command"), f"invalid runtime in {path}"
    assert "docker:prune_safe" not in data.get("requested_scopes", []), f"forbidden scope in {path}"
    if data["runtime"] == "http":
        assert data.get("endpoint_url", "").endswith("/run"), f"invalid endpoint_url in {path}"
    if data["runtime"] == "command":
        assert data.get("entrypoint"), f"missing entrypoint in {path}"
    schema_by_key = {f["key"]: f for f in data["config_schema"]}
    assert schema_by_key.get("plugin_token", {}).get("type") == "secret", f"missing secret plugin_token in {path}"
    for field in data["config_schema"]:
        assert field["type"] in valid_types, f"invalid field type {field} in {path}"
    print(f"OK: {path} (id={data['id']}, runtime={data['runtime']}, fields={len(data['config_schema'])})")
endef
export VERIFY_JSON_SCRIPT

verify-json:
	@echo "==> verifying plugin manifests"
	@python3 -c "$$VERIFY_JSON_SCRIPT"

build:
	@echo "==> building hardened static binary ($(BINARY_NAME))"
	@mkdir -p $(DIST_DIR)
	@cd $(PLUGIN_DIR) && CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o ../../$(DIST_DIR)/$(BINARY_NAME) ./cmd/cert-expiry-watch
	@cd $(DIST_DIR) && sha256sum $(BINARY_NAME) > SHA256SUMS
	@cat $(DIST_DIR)/SHA256SUMS

clean:
	@rm -rf $(DIST_DIR)
