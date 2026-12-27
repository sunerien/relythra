GO_PACKAGES := ./cmd/... ./internal/... ./migrations/... ./test/evaluation
GO_FILES := $$(find cmd internal migrations test/evaluation -type f -name '*.go')
COMPOSE := docker compose --file deploy/compose/compose.yaml

.PHONY: fmt fmt-check vet test build web-install web-check web-browser case-check demo-artifact-check compose-config smoke demo-smoke demo-smoke-repeat slow-sql-e2e runtime-smoke fault-smoke control-eval evaluation evaluation-gate dev-script-check check

fmt:
	gofmt -w $(GO_FILES)

fmt-check:
	@unformatted="$$(gofmt -l $(GO_FILES))"; \
	if [ -n "$$unformatted" ]; then \
		printf 'The following Go files need gofmt:\n%s\n' "$$unformatted"; \
		exit 1; \
	fi

vet:
	go vet $(GO_PACKAGES)

test:
	go test $(GO_PACKAGES)

build:
	go build ./cmd/...

web-install:
	npm --prefix web ci

web-check:
	npm --prefix web run lint
	npm --prefix web run typecheck
	npm --prefix web test -- --run
	npm --prefix web run build

web-browser:
	npm --prefix web run test:browser

case-check:
	go run ./cmd/relythra-casecheck test/evaluation/cases

demo-artifact-check:
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -p 'demo_*_test.py'
	bash -n scripts/demo-smoke.sh scripts/demo-repeat-smoke.sh

compose-config:
	$(COMPOSE) config --quiet

smoke:
	./scripts/smoke.sh

demo-smoke:
	./scripts/demo-smoke.sh

demo-smoke-repeat:
	./scripts/demo-repeat-smoke.sh

control-eval: case-check
	go test -tags=evaluation -count=1 -v ./internal/api -run '^Test(ControlScoring.*|ReleaseControls)$$'

evaluation:
	bash test/evaluation/run.sh report

evaluation-gate:
	bash test/evaluation/run.sh gate

fault-smoke: case-check
	python3 scripts/demo_faults.py --profile evaluation

runtime-smoke:
	bash scripts/runtime-smoke.sh

.PHONY: security-acceptance
security-acceptance: web-install
	RELYTHRA_SECURITY_ACCEPTANCE=true RELYTHRA_DEMO_BROWSER=true RELYTHRA_DEMO_SMOKE_SCENARIO=slow-sql ./scripts/demo-smoke.sh

slow-sql-e2e: web-install
	RELYTHRA_DEMO_BROWSER=true RELYTHRA_DEMO_SMOKE_SCENARIO=slow-sql ./scripts/demo-repeat-smoke.sh

dev-script-check:
	bash -n scripts/dev.sh scripts/dev_test.sh
	bash scripts/dev_test.sh

check: fmt-check vet test build web-check case-check demo-artifact-check compose-config dev-script-check
