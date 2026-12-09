#!/usr/bin/env bash

set -euo pipefail

repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
run_id="${PPID}-$$"
network_name="praxis-gateway-db-${run_id}"
postgres_name="praxis-gateway-postgres-${run_id}"
mysql_name="praxis-gateway-mysql-${run_id}"
tidb_name="praxis-gateway-tidb-${run_id}"

postgres_image=${PRAXIS_LLM_GATEWAY_TEST_POSTGRES_IMAGE:-postgres:16.16}
mysql_image=${PRAXIS_LLM_GATEWAY_TEST_MYSQL_IMAGE:-mysql:8.4.13}
tidb_image=${PRAXIS_LLM_GATEWAY_TEST_TIDB_IMAGE:-pingcap/tidb:v8.5.8}
database_password="integration-only"

cleanup() {
	docker rm -f "$postgres_name" "$mysql_name" "$tidb_name" >/dev/null 2>&1 || true
	docker network rm "$network_name" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

require_image() {
	local image=$1
	if ! docker image inspect "$image" >/dev/null 2>&1; then
		docker pull "$image"
	fi
}

mapped_port() {
	local container=$1
	local port=$2
	docker port "$container" "${port}/tcp" | sed -n '1s/.*://p'
}

wait_for_postgres() {
	for _ in $(seq 1 120); do
		if docker exec "$postgres_name" pg_isready -U praxis_gateway -d praxis_gateway >/dev/null 2>&1; then
			return
		fi
		sleep 1
	done
	docker logs --tail 80 "$postgres_name" >&2
	return 1
}

wait_for_mysql() {
	for _ in $(seq 1 180); do
		if docker exec "$mysql_name" mysqladmin ping -h 127.0.0.1 -uroot "-p${database_password}" --silent >/dev/null 2>&1; then
			return
		fi
		sleep 1
	done
	docker logs --tail 80 "$mysql_name" >&2
	return 1
}

wait_for_tidb() {
	local status_port=$1
	for _ in $(seq 1 120); do
		if curl --fail --silent --show-error --max-time 2 "http://127.0.0.1:${status_port}/status" >/dev/null 2>&1; then
			return
		fi
		sleep 1
	done
	docker logs --tail 80 "$tidb_name" >&2
	return 1
}

command -v docker >/dev/null
command -v curl >/dev/null
docker info >/dev/null

require_image "$postgres_image"
require_image "$mysql_image"
require_image "$tidb_image"

docker network create "$network_name" >/dev/null

docker run --detach --name "$postgres_name" --network "$network_name" \
	--publish 127.0.0.1:0:5432 \
	--tmpfs /var/lib/postgresql/data:rw,nosuid,noexec,size=512m \
	--env POSTGRES_DB=praxis_gateway \
	--env POSTGRES_USER=praxis_gateway \
	--env "POSTGRES_PASSWORD=${database_password}" \
	"$postgres_image" >/dev/null
docker run --detach --name "$mysql_name" --network "$network_name" \
	--publish 127.0.0.1:0:3306 \
	--tmpfs /var/lib/mysql:rw,nosuid,noexec,size=1g \
	--env MYSQL_DATABASE=praxis_gateway \
	--env MYSQL_USER=praxis_gateway \
	--env "MYSQL_PASSWORD=${database_password}" \
	--env "MYSQL_ROOT_PASSWORD=${database_password}" \
	"$mysql_image" --skip-log-bin >/dev/null
docker run --detach --name "$tidb_name" --network "$network_name" \
	--publish 127.0.0.1:0:4000 \
	--publish 127.0.0.1:0:10080 \
	"$tidb_image" --store=unistore --path= -L=warn >/dev/null

wait_for_postgres
wait_for_mysql
tidb_status_port=$(mapped_port "$tidb_name" 10080)
wait_for_tidb "$tidb_status_port"

postgres_port=$(mapped_port "$postgres_name" 5432)
mysql_port=$(mapped_port "$mysql_name" 3306)
tidb_port=$(mapped_port "$tidb_name" 4000)

export PRAXIS_LLM_GATEWAY_TEST_POSTGRES_DSN="postgres://praxis_gateway:${database_password}@127.0.0.1:${postgres_port}/praxis_gateway?sslmode=disable&connect_timeout=5"
export PRAXIS_LLM_GATEWAY_TEST_POSTGRES_SCHEMA=public
export PRAXIS_LLM_GATEWAY_TEST_MYSQL_DSN="praxis_gateway:${database_password}@tcp(127.0.0.1:${mysql_port})/praxis_gateway?parseTime=true&timeout=5s&readTimeout=5s&writeTimeout=5s"
export PRAXIS_LLM_GATEWAY_TEST_TIDB_DSN="root:@tcp(127.0.0.1:${tidb_port})/test?parseTime=true&timeout=5s&readTimeout=5s&writeTimeout=5s"

cd "$repository_root"
go test ./internal/runtimebindings/modelgateway -run '^TestExternalDatabaseModelGatewayContract$' -count=1 -v
