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
def check_ubla(bucket):
    if bucket.iam_configuration.uniform_bucket_level_access_enabled:
        return False
    return True
def check_pap(bucket):
    if bucket.iam_configuration.public_access_prevention == "enforced":
        return False
    return True
def check_versioning(bucket):
    if bucket.versioning_enabled:
        return False
    return True
def check_logging(bucket):
    if not bucket._properties.get("logging"):
        return True
    return False
if __name__ == "__main__":
    client = storage.Client(project="gcp-cspm-scanner")
    buckets = list(client.list_buckets())

    for bucket in buckets:
        is_public = check_public_access(bucket)
        is_authenticated = check_public_authenticated_access(bucket)
        is_ubla = check_ubla(bucket)
        is_pap = check_pap(bucket)
        is_versioning = check_versioning(bucket)
        is_logging = check_logging(bucket)
        print(f"{bucket.name}: allUsers={is_public}")
        print(f"{bucket.name}: allAuthenticatedUsers={is_authenticated}")
        print(f"{bucket.name}: ubla_disabled={is_ubla}")
        print(f"{bucket.name}: pap_disabled={is_pap}")
        print(f"{bucket.name}: versioning_disabled={is_versioning}")
        print(f"{bucket.name}: logging_disabled={is_logging}")