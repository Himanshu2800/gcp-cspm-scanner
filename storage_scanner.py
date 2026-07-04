from google.cloud import storage
def get_bucket_iam_policy(bucket):
	policy=bucket.get_iam_policy(requested_policy_version=1)
	return policy

def check_public_access(bucket):
	policy=get_bucket_iam_policy(bucket)
	for binding in policy.bindings:
		if "allUsers" in binding["members"]:
			return True
	return False

def check_public_authenticated_access(bucket):
    policy = get_bucket_iam_policy(bucket)
    for binding in policy.bindings:
        if "allAuthenticatedUsers" in binding["members"]:
            return True
    return False

if __name__ == "__main__":
    client = storage.Client(project="gcp-cspm-scanner")
    buckets = list(client.list_buckets())

    for bucket in buckets:
        is_public = check_public_access(bucket)
        is_authenticated = check_public_authenticated_access(bucket)
        print(f"{bucket.name}: public={is_public}")
        print(f"{bucket.name}: public={is_authenticated}")
