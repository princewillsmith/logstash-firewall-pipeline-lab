.PHONY: test up template ddos baseline live ui down
test:      ## offline tests
	python3 -m unittest -v tests.test_unit
up:        ## Elasticsearch + Logstash
	docker compose up -d --wait
	python3 scripts/es_setup.py
ui:        ## add Kibana on :5601
	docker compose --profile ui up -d
ddos:      ## send the DDoS scenario (27,300 events)
	python3 -m generator.panlog --scenario ddos
baseline:  ## send normal traffic only
	python3 -m generator.panlog --scenario baseline
live:      ## live tests against the running stack
	LAB_LIVE=1 python3 -m unittest -v tests.test_live
down:
	docker compose down -v
