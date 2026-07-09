from google.cloud import storage
client = storage.Client(project="gcp-cspm-scanner")
buckets = list(client.list_buckets())
print(f"Connected Sucessfully. Buckets found: {len(buckets)}")