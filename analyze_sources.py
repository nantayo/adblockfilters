"""规则源统计分析（手工/按月运行，与每日出成品无关）。

逐个上游统计：屏蔽域名数、独有贡献、中文覆盖，用于评估要不要增删规则源。
上游原始规则现拉一份到临时目录，不进 git。

依赖 update.py 的下载/行解析函数，避免维护两份解析逻辑。
"""
import os
import shutil
import tempfile
from collections import Counter, defaultdict

import update as U

CN_BRANDS = (
    'baidu', 'bdstatic', 'bdimg', 'hao123', 'iqiyi',
    'tencent', 'gtimg', 'qpic', 'qlogo', 'tenpay', 'foxmail',
    'weixin', 'wechat',
    'alibaba', 'taobao', 'tmall', 'alipay', 'aliyun',
    'alicdn', 'alimama', 'alipayobjects',
    'qcloud', 'myqcloud',
    'bytedance', 'toutiao', 'douyin', 'pstatp', 'snssdk',
    'byteimg', 'ixigua', 'feishu',
    'xiaomi', 'miui', 'mijia', 'hpplay',
    'huawei', 'huaweicloud', 'hicloud', 'hicdn',
    'jingdong', 'meituan', 'dianping', 'pinduoduo',
    'suning', 'dangdang',
    'xiaojukeji', 'didiglobal',
    'ctrip', 'qunar', 'tuniu',
    'amap', 'gaode', 'autonavi',
    'bilibili', 'hdslb', 'youku', 'letv', 'pptv', 'mgtv', 'wasu',
    'kuaishou', 'gifshow',
    'zhihu', 'douban', 'tieba',
    'netease', 'sinaimg', 'weibo', 'sinaedge',
    'ifeng', 'phoenix', 'sohu',
    'kugou', 'kuwo', 'xiami', 'ximalaya',
    'qihoo', 'kingsoft', 'sogou',
    'unionpay', 'umeng',
    'ucweb', 'eleme',
    'gdtimg',
)


def is_cn_domain(domain: str) -> bool:
    lower = domain.lower()
    if lower.endswith('.cn'):
        return True
    return any(kw in lower for kw in CN_BRANDS)


def extract_tld_hint(domain):
    parts = domain.split('.')
    if len(parts) < 2:
        return domain
    if (len(parts) >= 3
            and parts[-2] in ('com', 'co', 'org', 'net', 'gov', 'edu', 'ac')
            and len(parts[-1]) == 2):
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:])


def region_hint(cn_ratio):
    if cn_ratio > 0.20:
        return "中文为主 (%.1f%% 中文域)" % (cn_ratio * 100)
    if cn_ratio > 0.05:
        return "中英混合 (%.1f%% 中文域)" % (cn_ratio * 100)
    return "国际为主 (%.1f%% 中文域)" % (cn_ratio * 100)


def analyze(rule_list, rules_dir):
    """逐个上游统计：屏蔽域名数、独有贡献、中文覆盖"""
    stats = []
    domain_to_sources = defaultdict(set)

    for rule in rule_list:
        filepath = os.path.join(rules_dir, rule.filename)
        if rule.type not in U.RULE_TYPES or not os.path.exists(filepath):
            stats.append({'name': rule.name, 'type': rule.type, 'exists': False})
            continue

        block_domains = set()
        with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                for fld, sub in U.parse_line(rule.type, line):
                    block_domains.add(U.full_domain(fld, sub))

        for d in block_domains:
            domain_to_sources[d].add(rule.name)

        tld_counter = Counter(extract_tld_hint(d) for d in block_domains)
        cn_domains = {d for d in block_domains if is_cn_domain(d)}
        stats.append({
            'name': rule.name, 'type': rule.type, 'exists': True,
            'domains': block_domains,
            'domain_count': len(block_domains),
            'top_tlds': tld_counter.most_common(5),
            'sample_domains': sorted(block_domains)[:8],
            'cn_domains': cn_domains,
            'cn_ratio': len(cn_domains) / len(block_domains) if block_domains else 0.0,
            'cn_samples': sorted(cn_domains)[:15],
        })

    print("loaded %d rules from README.md" % len(rule_list))
    print("=" * 130)
    print("per-source statistics")
    print("=" * 130)
    print("%-32s %-6s %10s" % ("source", "type", "domains"))
    print("-" * 130)
    for s in sorted(stats, key=lambda x: -x.get('domain_count', 0)):
        if not s.get('exists'):
            print("%-32s %-6s   (download failed)" % (s['name'], s['type']))
            continue
        print("%-32s %-6s %10d" % (s['name'], s['type'], s['domain_count']))
        print("    Top TLD : %s" % ', '.join(
            "%s(%d)" % (tld, cnt) for tld, cnt in s['top_tlds']))
        print("    样本    : %s" % ', '.join(s['sample_domains']))

    print()
    print("=" * 130)
    print("marginal contribution (domains ONLY this source has)")
    print("=" * 130)
    rows = []
    for s in stats:
        if not s.get('exists'):
            continue
        ex = sum(1 for d in s['domains'] if len(domain_to_sources[d]) == 1)
        own = s['domain_count']
        rows.append((s['name'], ex, own, ex / own if own else 0.0))
    for name, ex, own, share in sorted(rows, key=lambda x: -x[1]):
        print("%-32s %14d / %-8d %13.1f%%" % (name, ex, own, share * 100))

    print()
    print("=" * 130)
    print("Chinese coverage")
    print("=" * 130)
    for s in sorted(stats, key=lambda x: -x.get('cn_ratio', 0)):
        if not s.get('exists'):
            continue
        print("\n### %s  [%s]" % (s['name'], s['type']))
        print("    区域判断   : %s" % region_hint(s['cn_ratio']))
        print("    中文域名数 : %d / %d  (%.2f%%)" % (
            len(s['cn_domains']), s['domain_count'], s['cn_ratio'] * 100))
        if s['cn_samples']:
            print("    中文样本   : %s" % ', '.join(s['cn_samples']))


def main():
    rule_list = U.read_rules(U.README_FILE)

    tmpdir = tempfile.mkdtemp(prefix='adblockfilters-src-')
    try:
        U.download_rules(rule_list, tmpdir)
        analyze(rule_list, tmpdir)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == '__main__':
    main()
