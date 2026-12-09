"""QuickSight SQL connection shapes shared by plan, preview, verification and restore."""
import re

SQL_PARAMETERS = {"redshift": "RedshiftParameters", "rds": "RdsParameters",
                  "postgresql": "PostgreSqlParameters", "mysql": "MySqlParameters",
                  "aurora_mysql": "AuroraParameters", "aurora_postgresql": "AuroraPostgreSqlParameters"}
SQL_ENGINES = {"REDSHIFT", "POSTGRESQL", "MYSQL", "AURORA", "AURORA_POSTGRESQL"}
FIELDS = {"host": "Host", "port": "Port", "database": "Database", "cluster_id": "ClusterId",
          "instance_id": "InstanceId"}
DNS_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"


def workgroup_host(name, target):
    domain = "amazonaws.com.cn" if target.region.startswith("cn-") else "amazonaws.com"
    return f"{name}.{target.account_id}.{target.region}.redshift-serverless.{domain}"


def sql_override(source_id, binding, target, engine=None, *, archived=False):
    kind = binding["type"]
    required = {"type", "secret_arn", "database"}
    required.update({"instance_id"} if kind == "rds" else {"host", "port"})
    if kind == "redshift":
        choices = binding.keys() & {"cluster_id", "workgroup_name"}
        if len(choices) != 1:
            raise ValueError("Redshift requires exactly one of cluster_id and workgroup_name")
        required.update(choices)
        if archived and "cluster_id" in choices and not (binding.keys() & {"host", "port"}):
            required -= {"host", "port"}
    missing = required - binding.keys()
    extra = binding.keys() - required - {"vpc_connection_arn"}
    if missing or extra:
        raise ValueError(f"missing fields {sorted(missing)}, unknown fields {sorted(extra)}")
    if engine is not None:
        engines = {"POSTGRESQL", "MYSQL"} if kind == "rds" else {"AURORA" if kind == "aurora_mysql" else kind.upper()}
        if engine not in engines:
            raise ValueError(f"binding {source_id} must match bundle data source type {engine}")

    def matches(key, pattern):
        value = binding[key]
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise ValueError(f"invalid {key} for {source_id}")

    matches("database", r"[A-Za-z_][A-Za-z0-9_$-]{0,127}")
    for key in ("cluster_id", "instance_id"):
        if key in binding:
            matches(key, r"(?!.*--)[a-z][a-z0-9-]{0,62}(?<!-)")
    if "workgroup_name" in binding:
        matches("workgroup_name", r"[a-z0-9-]{3,63}")
    if "host" in binding:
        matches("host", rf"(?=.{{1,253}}$){DNS_LABEL}(?:\.{DNS_LABEL})*")
        if type(binding["port"]) is not int or not 1 <= binding["port"] <= 65535:
            raise ValueError(f"invalid port for {source_id}")
    if "cluster_id" in binding and ".redshift-serverless." in binding.get("host", "").lower():
        raise ValueError("a Serverless endpoint requires workgroup_name instead of cluster_id")
    if "workgroup_name" in binding and binding["host"] != workgroup_host(binding["workgroup_name"], target):
        raise ValueError("workgroup_name must match the canonical target Redshift Serverless host")
    scope = rf"{re.escape(target.region)}:{target.account_id}"
    partition = "aws-cn" if target.region.startswith("cn-") else "aws-us-gov" if target.region.startswith("us-gov-") else "aws"
    matches("secret_arn", rf"arn:{partition}:secretsmanager:{scope}:secret:[A-Za-z0-9/_+=.@-]+")
    params = {field: binding[key] for key, field in FIELDS.items() if key in binding}
    result = {"DataSourceId": source_id, "DataSourceParameters": {SQL_PARAMETERS[kind]: params},
              "Credentials": {"SecretArn": binding["secret_arn"]}}
    if "vpc_connection_arn" in binding:
        matches("vpc_connection_arn", rf"arn:{partition}:quicksight:{scope}:vpcConnection/[A-Za-z0-9_-]+")
        result["VpcConnectionProperties"] = {"VpcConnectionArn": binding["vpc_connection_arn"]}
    return result


def sql_fields(data, shape):
    params = data.get("DataSourceParameters", {}).get(shape, {})
    values = {"Type": data.get("Type"), **{field: params.get(field) for field in FIELDS.values()},
              "SecretArn": data.get("SecretArn"), "VpcConnectionArn": data.get("VpcConnectionProperties", {}).get("VpcConnectionArn")}
    if shape == "RedshiftParameters" and not params.get("ClusterId") and params.get("Host"):
        values["WorkgroupName"] = params["Host"].partition(".")[0]
    if shape == "RedshiftParameters":
        for key in ("IAMParameters", "FederatedCatalog"):
            if params.get(key):
                values[key] = params[key]
        if params.get("IdentityCenterConfiguration", {}).get("EnableIdentityPropagation"):
            values["EnableIdentityPropagation"] = True
    return values


def require_sql_readback(client, plan):
    if "REDSHIFT" in plan.get("sql_types", {}).values():
        model = client.meta.service_model.shape_for("RedshiftParameters")
        if "FederatedCatalog" not in model.members:
            raise ValueError("upgrade boto3 to verify Redshift: this SDK cannot read FederatedCatalog")


def connection_comparisons(engine, override, live):
    shape, = override["DataSourceParameters"]
    expected = sql_fields({**override, "Type": engine, "SecretArn": override["Credentials"]["SecretArn"]}, shape)
    actual_shape = next(iter(live.get("DataSourceParameters", {})), None)
    actual = sql_fields(live, actual_shape)
    expected["ParameterType"], actual["ParameterType"] = shape, actual_shape
    for key in sorted(expected.keys() | actual.keys()):
        if key in {"Host", "Port"} and expected.get("ClusterId") and expected["Host"] is None:
            continue  # AWS may resolve a cluster-only archived connection to an endpoint.
        if expected.get(key) is not None or actual.get(key) is not None:
            yield key, actual.get(key), expected.get(key)


def archived_sql_override(source_id, source, target, recorded=None):
    outer = source.get("dataSourceParameters", {})
    if not isinstance(outer, dict) or len(outer) != 1:
        raise ValueError("expected one archived SQL parameter shape")
    key, params = next(iter(outer.items()))
    kind = next((kind for kind, shape in SQL_PARAMETERS.items() if shape[0].lower() + shape[1:] == key), None)
    if not kind or not isinstance(params, dict):
        raise ValueError(f"unsupported archived SQL parameters {key}")
    binding = {"type": kind}
    for field, value in params.items():
        config_key = next((k for k, api in FIELDS.items() if api[0].lower() + api[1:] == field), None)
        if not config_key:
            raise ValueError(f"unsupported archived SQL parameter {field}")
        binding[config_key] = value
    creds = source.get("credentials", {})
    if not isinstance(creds, dict) or set(creds) - {"secretArn"}:
        raise ValueError("only secret ARN credentials can be restored")
    secret = source.get("secretArn") or creds.get("secretArn")
    if creds.get("secretArn", secret) != secret or (recorded is None and not secret):
        raise ValueError("missing or inconsistent archived secret ARN")
    properties = source.get("vpcConnectionProperties")
    vpc = properties.get("vpcConnectionArn") if isinstance(properties, dict) else None
    if recorded is None:
        if not vpc:
            raise ValueError("missing archived VPC connection ARN")
    else:
        if properties is not None and not isinstance(properties, dict):
            raise ValueError("invalid archived VPC connection properties")
        if secret and recorded["secret_arn"] and secret != recorded["secret_arn"]:
            raise ValueError("archived and live secret ARNs differ")
        if vpc and recorded["vpc_connection_arn"] and vpc != recorded["vpc_connection_arn"]:
            raise ValueError("archived and live VPC connection ARNs differ")
        secret = secret or recorded["secret_arn"]
        vpc = vpc or recorded["vpc_connection_arn"]
        if not secret:
            raise ValueError(f"data source {source_id} has no secret ARN; it can't be restored by this tool")
    binding["secret_arn"] = secret
    if vpc:
        binding["vpc_connection_arn"] = vpc
    if kind == "redshift" and "cluster_id" not in binding:
        host = binding.get("host")
        if not isinstance(host, str):
            raise ValueError("missing archived Redshift host or cluster ID")
        binding["workgroup_name"] = host.partition(".")[0]
    return sql_override(source_id, binding, target, source["type"], archived=True)
