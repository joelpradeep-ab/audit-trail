.PHONY: install playground run test

install:
	uv sync

playground:
	uv run adk web app --host 127.0.0.1 --port 18081

run:
	uv run adk run app

test:
	uv run pytest tests/ -v
