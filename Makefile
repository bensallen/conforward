GORELEASER ?= goreleaser

.PHONY: snapshot test-rpm

snapshot:
	$(GORELEASER) release --snapshot --clean

test-rpm: snapshot
	./packaging/test-rpm.sh
