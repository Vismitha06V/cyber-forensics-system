from backend.data_pipeline.kaggle_parsers import iter_events

for i, event in enumerate(iter_events()):
    print(event["evidence_id"], event["category"], "port", event["data"]["dest_port"], event["data"]["label"])
    if i == 4:
        break