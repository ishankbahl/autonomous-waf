# A stand-in AWS account: the real AWS library runs, but every answer comes from here (2026-12-25)
import io
import json
import pathlib
import threading

from boto3 import Session
from botocore.awsrequest import AWSResponse
from botocore.exceptions import ParamValidationError
from botocore.validate import validate_parameters

from bench.aws_files import ACCOUNT, ACL

DIST, BALANCER = "EDFDVBD6EXAMPLE", "app/shop/50dc6c495c0c9188"
ORIGINS = {"Quantity": 1, "Items": [{"Id": "o", "DomainName": "shop.example.com"}]}
FIREWALL_BUCKET, ACCESS_BUCKET = "aws-waf-logs-shop", "shop-access-logs"


def acl_arn(region="us-east-1", scope="global", name=ACL):
    return f"arn:aws:wafv2:{region}:{ACCOUNT}:{scope}/webacl/{name}/1111"


# The library changes the request values before the answer step, so keep a copy.
def remember(params, context, **_):
    context["sent"] = dict(params)


class FakeAws:
    def __init__(self):
        self.acls, self.logging, self.buckets, self.groups = {}, {}, {}, {}
        self.legacy, self.deliveries, self.balancer = {"Enabled": False, "IncludeCookies": False, "Bucket": "", "Prefix": ""}, [], []
        self.denied, self.closed, self.why, self.calls, self.lock = {}, set(), "no", [], threading.Lock()

    def firewall(self, to, region="us-east-1", scope="global", name=ACL, **logging):
        arn = acl_arn(region, scope, name)
        self.acls.setdefault(("CLOUDFRONT" if scope == "global" else "REGIONAL", region), []).append(arn)
        if to:
            self.logging[arn] = {"ResourceArn": arn, "LogDestinationConfigs": [to], **logging}

    def upload(self, bucket, folder, prefix=""):
        for path in pathlib.Path(folder).rglob("*.gz"):
            self.buckets.setdefault(bucket, {})[prefix + path.relative_to(folder).as_posix()] = path.read_bytes()

    def session(self, profile_name=None):
        made = Session("test", "test", region_name="us-east-1")
        made.events.register("before-parameter-build", remember)
        made.events.register("before-call", self.answer)
        return made

    def answer(self, model, context, request_signer, **_):
        service, region, sent = model.service_model.service_name, request_signer.region_name, context["sent"]
        with self.lock:
            self.calls.append((service, model.name, region))
        if (model.name, sent.get("Bucket")) in self.closed:
            return AWSResponse("", 403, {}, b""), {"Error": {"Code": "AccessDenied", "Message": self.why}, "ResponseMetadata": {}}
        if model.name in self.denied:
            return AWSResponse("", 403, {}, b""), {"Error": {"Code": self.denied[model.name], "Message": self.why}, "ResponseMetadata": {}}
        try:
            out = getattr(self, model.name)(region, **sent)
        except KeyError:
            return AWSResponse("", 404, {}, b""), {"Error": {"Code": "NoSuchKey", "Message": "gone"}, "ResponseMetadata": {}}
        try:
            validate_parameters(out, model.output_shape)
        except ParamValidationError as e:
            raise AssertionError(f"the stand-in's answer is not one AWS could give: {e}") from None
        return AWSResponse("", 200, {}, b""), out | {"ResponseMetadata": {}}

    def GetCallerIdentity(self, region):
        return {"Account": ACCOUNT}

    def ListWebACLs(self, region, Scope, Limit, NextMarker="0"):
        arns, at = self.acls.get((Scope, region), []), int(NextMarker)
        out = {"WebACLs": [{"Name": a.split("/")[2], "ARN": a, "Id": "1111"} for a in arns[at:at + 1]]}
        return out | ({"NextMarker": str(at + 1)} if at + 1 < len(arns) else {})

    def ListLoggingConfigurations(self, region, Scope, Limit):
        return {"LoggingConfigurations": [self.logging[a] for a in self.acls.get((Scope, region), []) if a in self.logging]}

    def ListResourcesForWebACL(self, region, WebACLArn, ResourceType):
        return {"ResourceArns": [f"arn:aws:elasticloadbalancing:{region}:{ACCOUNT}:loadbalancer/{BALANCER}"] if self.balancer else []}

    def DescribeLoadBalancerAttributes(self, region, LoadBalancerArn):
        return {"Attributes": self.balancer}

    def ListDistributionsByWebACLId(self, region, WebACLId, Marker=""):
        item = {"Id": DIST, "ARN": f"arn:aws:cloudfront::{ACCOUNT}:distribution/{DIST}", "Status": "Deployed", "LastModifiedTime": 0, "DomainName": "d111.cloudfront.net", "Aliases": {"Quantity": 0}, "Origins": ORIGINS,
                "DefaultCacheBehavior": {"TargetOriginId": "o", "ViewerProtocolPolicy": "https-only"}, "CacheBehaviors": {"Quantity": 0}, "CustomErrorResponses": {"Quantity": 0}, "Comment": "", "PriceClass": "PriceClass_All",
                "Enabled": True, "ViewerCertificate": {}, "Restrictions": {"GeoRestriction": {"RestrictionType": "none", "Quantity": 0}}, "WebACLId": WebACLId, "HttpVersion": "http2", "IsIPV6Enabled": True, "Staging": False}
        return {"DistributionList": {"Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": 1, "Items": [item]}}

    def GetDistributionConfig(self, region, Id):
        return {"DistributionConfig": {"CallerReference": "x", "Origins": ORIGINS, "DefaultCacheBehavior": {"TargetOriginId": "o", "ViewerProtocolPolicy": "https-only"}, "Comment": "", "Enabled": True, "Logging": self.legacy}}

    def DescribeDeliverySources(self, region):
        arn = f"arn:aws:cloudfront::{ACCOUNT}:distribution/{DIST}"
        return {"deliverySources": [{"name": "shop", "resourceArns": [arn], "logType": "ACCESS_LOGS", "service": "cloudfront"}] if self.deliveries else []}

    def DescribeDeliveries(self, region):
        return {"deliveries": [{"id": str(n), "deliverySourceName": "shop", "deliveryDestinationArn": f"arn:aws:logs:us-east-1:{ACCOUNT}:delivery-destination:{n}", "deliveryDestinationType": "S3", "s3DeliveryConfiguration": d["s3"]} for n, d in enumerate(self.deliveries)]}

    def GetDeliveryDestination(self, region, name):
        d = self.deliveries[int(name)]
        return {"deliveryDestination": {"name": name, "outputFormat": d["format"], "deliveryDestinationConfiguration": {"destinationResourceArn": d["to"]}}}

    def ListObjectsV2(self, region, Bucket, Prefix="", ContinuationToken="0", **_):
        keys, at = sorted(k for k in self.buckets.get(Bucket, {}) if k.startswith(Prefix)), int(ContinuationToken)
        out = {"Contents": [{"Key": k, "Size": len(self.buckets[Bucket][k]), "StorageClass": "STANDARD"} for k in keys[at:at + 10]]}
        return out | ({"NextContinuationToken": str(at + 10)} if at + 10 < len(keys) else {})

    def GetObject(self, region, Bucket, Key, **_):
        return {"Body": io.BytesIO(self.buckets[Bucket][Key])}

    def FilterLogEvents(self, region, logGroupName, startTime, endTime, filterPattern, nextToken="0"):
        rows, at = [m for m in self.groups[logGroupName] if startTime <= json.loads(m)["timestamp"] <= endTime], int(nextToken)
        out = {"events": [{"message": m} for m in rows[at:at + 50]]}
        return out | ({"nextToken": str(at + 50)} if at + 50 < len(rows) else {})
