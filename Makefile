IMAGE ?= voiceguard
PORT  ?= 8000

.PHONY: run serve test bench build clean

# ONE COMMAND: build the image, run the simulated sample workflow end to end (ingest -> evaluate -> audit),
# scan all 10 invariants, print a summary. Exits non-zero if any invariant is violated.
run: build
	docker run --rm $(IMAGE)

# Same, then keep serving the API + dashboard at http://localhost:$(PORT)/
serve: build
	docker run --rm -p $(PORT):8000 $(IMAGE) demo --serve

build:
	docker build -t $(IMAGE) .

# Full test suite inside the pinned test image.
test:
	docker build --target test -t $(IMAGE)-test .
	docker run --rm $(IMAGE)-test

# Detection + load benchmarks inside the runtime image (results are printed; see benchmarks/results/ for saved runs).
bench: build
	docker run --rm --entrypoint python $(IMAGE) -m benchmarks.detection --n 3000 --bootstrap 200 --out /tmp/detection.json

clean:
	-docker rmi $(IMAGE) $(IMAGE)-test
