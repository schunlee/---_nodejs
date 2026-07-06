var signer = require('./signer');
var http = require("http");

// 认证用的ak和sk硬编码到代码中或者明文存储都有很大的安全风险，建议在配置文件或者环境变量中密文存放，使用时解密，确保安全；
// 本示例以ak和sk保存在环境变量中来实现身份验证为例，运行本示例前请先在本地环境中设置环境变量HUAWEICLOUD_SDK_AK和HUAWEICLOUD_SDK_SK。
var ak = "b57db56c54274784a2c339d2f2047d47"
var sk = "ea8862e3184f45a28112bf84549ca37a"

var sig = new signer.Signer();
sig.Key = ak;
sig.Secret = sk;

var r = new signer.HttpRequest("POST", "eda10e8102dd480e89b3a390d37e7bef.apig.cn-north-4.huaweicloudapis.com/getOrgStruct/1000");
r.headers = {"x-stage": "RELEASE"};
r.body = '{"a":1}';

var opt = sig.Sign(r);
opt.headers["Authorization"] = opt.headers["x-Authorization"]
console.log(opt);
console.log(opt.headers["X-Sdk-Date"]);
console.log(opt.headers["x-Authorization"]);

var req = http.request(opt, function (res) {
    console.log(res.statusCode);
    console.log('headers:', JSON.stringify(res.headers));
    res.on("data", function (chunk) {
        console.log(chunk.toString())
    })
});

req.on("error", function (err) {
    console.log(err.message)
});
req.write(r.body);
req.end();
