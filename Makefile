.PHONY: vet test verify-json package build clean

DIST_DIR ?= dist
PLUGINS := cert-expiry-watch dns-resolver-watch http-endpoint-probe
ARCHES ?= linux/amd64,linux/arm64
CATALOG_BASE_URL ?= https://github.com/ydddj/brideck-plugins/releases/download/v1.0.0

vet:
	@for p in $(PLUGINS); do \
		echo "==> go vet (plugins/$$p)"; \
		(cd plugins/$$p && timeout 120 go vet ./...) || exit 1; \
	done

test:
	@for p in $(PLUGINS); do \
		echo "==> go test -race (plugins/$$p)"; \
		(cd plugins/$$p && timeout 180 go test -race -count=1 -timeout 120s ./...) || exit 1; \
	done

define VERIFY_JSON_SCRIPT
import json, re

id_re = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$$")
valid_types = {"string", "secret", "bool", "number", "select"}
plugins = ["cert-expiry-watch", "dns-resolver-watch", "http-endpoint-probe"]

for pid in plugins:
    http_path = f"plugins/{pid}/plugin.json"
    cmd_path = f"plugins/{pid}/plugin.command.json"
    loaded = {}
    for path in (http_path, cmd_path):
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        loaded[path] = data
        assert data["id"] == pid, f"id mismatch in {path}"
        assert id_re.match(data["id"]), f"invalid id in {path}"
        assert data["api_version"] == 1, f"invalid api_version in {path}"
        assert data["runtime"] in ("http", "command"), f"invalid runtime in {path}"
        assert data.get("default_enabled") is False, f"default_enabled must be false in {path}"
        assert "docker:prune_safe" not in data.get("requested_scopes", []), f"forbidden scope in {path}"
        if data["runtime"] == "http":
            url = data.get("endpoint_url", "")
            assert url.startswith("http://127.0.0.1:") and url.endswith("/run"), f"invalid endpoint_url in {path}"
            assert "@" not in url, f"userinfo forbidden in endpoint_url in {path}"
        if data["runtime"] == "command":
            ep = data.get("entrypoint", "")
            assert ep == f"bin/{pid}", f"invalid entrypoint {ep} in {path}"
        schema_by_key = {f["key"]: f for f in data["config_schema"]}
        assert schema_by_key.get("plugin_token", {}).get("type") == "secret", f"missing secret plugin_token in {path}"
        for field in data["config_schema"]:
            assert field["type"] in valid_types, f"invalid field type {field} in {path}"
            if field["type"] == "select":
                opts = field.get("options", [])
                assert len(opts) >= 1, f"select field missing options in {path}"
        print(f"OK: {path} (id={data['id']}, runtime={data['runtime']}, fields={len(data['config_schema'])})")

    # Verify manifest parity between http and command definitions
    h, c = loaded[http_path], loaded[cmd_path]
    assert h["runtime"] == "http" and c["runtime"] == "command", f"unexpected runtimes for {pid}"
    for key in ("id", "name", "version", "api_version", "description", "capabilities", "requested_scopes", "config_schema"):
        assert h[key] == c[key], f"manifest parity mismatch on {key} for {pid}"
endef
export VERIFY_JSON_SCRIPT

verify-json:
	@echo "==> verifying plugin manifests (all $(words $(PLUGINS)) plugins)"
	@python3 -c "$$VERIFY_JSON_SCRIPT"

package:
	@bash scripts/package-catalog.sh --base-url "$(CATALOG_BASE_URL)" --out-dir "$(DIST_DIR)" --arches "$(ARCHES)"

build: package

clean:
	@rm -rf $(DIST_DIR)
