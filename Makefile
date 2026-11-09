.PHONY: protobuf run-app compose-up compose-down compose-deps-up generate-keys dev

protobuf:
	mkdir -p genproto/auth
	protoc -I proto \
		--go_out=genproto/auth --go_opt=paths=source_relative \
		--go-grpc_out=genproto/auth --go-grpc_opt=paths=source_relative \
		auth.proto

run-app:
	set -a && source .env.local && set +a && go run .

compose-up:
	docker compose --env-file .env.local up -d --build
compose-down:
	docker compose --env-file .env.local down

compose-deps-up:
	docker compose --env-file .env.local up -d psql redis

dev:
	@$(MAKE) compose-deps-up
	sleep 1
	@$(MAKE) run-app

generate-keys:
	mkdir -p keys
	openssl genpkey -algorithm ED25519 -out keys/private.pem
	openssl pkey -in keys/private.pem -pubout -out keys/public.pem
