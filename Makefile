.PHONY: all demo build online review mutation verify handover handover-test handover-verify clean

all: demo handover

demo:
	./run_demo.sh

build:
	./coop build

online:
	python3 scripts/online_flow.py

review:
	python3 scripts/external_review.py
	python3 scripts/mutation_sequence.py

mutation:
	python3 scripts/mutation_sequence.py

handover:
	python3 scripts/handover_demo.py

handover-test:
	python3 scripts/test_handover.py -v

handover-verify:
	python3 scripts/verify_handover.py

verify:
	@test -n "$(BUNDLE)" || (echo "usage: make verify BUNDLE=path [ORIGINAL=path]"; exit 2)
	./verify_independent.py "$(BUNDLE)" $(if $(ORIGINAL),--original "$(ORIGINAL)",)

clean:
	rm -rf cabinet/private/keys cabinet/private/originals cabinet/private/witness-log
	rm -rf deliverables/bundles/* deliverables/reader-originals/* deliverables/trust/*
