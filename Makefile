.PHONY: build test cover demo fmt

build:
	go build -o bin/minder-remediate ./cmd/minder-remediate

test:
	go test -race -count=1 ./...

cover:
	go test -count=1 -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1

fmt:
	gofmt -w .

# Preview every failing rule of the demo profile against this checkout.
demo: build
	./bin/minder-remediate profile \
		--profile testdata/profile.yaml \
		--rule-types-dir testdata/rule-types \
		--entity testdata/repo.yaml \
		--eval-results testdata/results.yaml \
		--repo-dir .
