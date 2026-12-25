#!/usr/bin/env python3
"""adblockfilters 单文件流水线：产出 dae 用的广告屏蔽 geodata。

流程：
  1. 从 README.md 的表格读取上游规则源配置（只读，不回写）
  2. 并发下载各源（任一源失败即中止，不用缺源的残次列表覆盖成品）
  3. 解析 host / dns 规则，统一规范成 {可注册域: {子域}}
  4. 先按父域去重，再对保留域做 A/AAAA 活性检测（本机 smartdns，配置见
     smartdns.conf，sqlite 增量缓存 domain.db）。判死的保留域会补测其被
     吸收的子域：只要还有一个活子域，父域就要保留（geodata 按后缀匹配，
     父域在列表里就能继续屏蔽这些子域）
  5. 剔除死域名，合并 custom_domains.txt，产出 rules/ 成品：adblockgeodata.dat

调试参数：
  -v            日志级别 INFO（-vv 为 DEBUG）
  --skip-check  跳过活性检测，只跑 解析→去重→产出 链路（不需要 smartdns）
"""
import argparse
import asyncio
import ipaddress
import logging
import os
import re
import sqlite3
import sys
import time
from typing import Dict, Iterable, List, NamedTuple, Optional, Set, Tuple

import dns.asyncresolver
import dns.resolver
import httpx
from tld import get_tld

# ---------------------------------------------------------------- 配置 ----

# 存活检测走工作流里临时拉起的本地 smartdns（见 smartdns.conf）
NAMESERVERS = os.environ.get("ADBLOCK_NS", "127.0.0.1").split(",")
PORT = int(os.environ.get("ADBLOCK_PORT", "5053"))
RETEST_ALIVE = 14 * 24 * 3600      # 有解析记录的域名 14 天才复测一次
MAX_TASK = 200                     # 并发上限

# 单个源最多忍 60 秒，连接阶段 10 秒，避免某个上游挂住拖死整个任务
TIMEOUT = httpx.Timeout(10.0, read=60.0, write=30.0, pool=10.0)

# 产出缩水/暴涨超过这个幅度就中止，别让一天的坏数据覆盖掉上一次的成品
MIN_RATIO, MAX_RATIO = 0.7, 1.5

RULE_TYPES = ('host', 'dns')
# 筛选 DNS 级别规则
INVALID_CHARS = set('/*$?#=:;|%^@,')
HOST_SINK_ADDRS = {'0.0.0.0', '127.0.0.1', '::', '::1'}
HOST_SKIP_DOMAINS = {
    'localhost', 'localhost.localdomain', 'local', '0.0.0.0',
    'broadcasthost', 'ip6-localhost', 'ip6-loopback',
}

PWD = os.path.dirname(os.path.abspath(__file__))
RULES_DIR = os.path.join(PWD, "rules")
DAT_FILE = os.path.join(RULES_DIR, "adblockgeodata.dat")
CUSTOM_FILE = os.path.join(PWD, "custom_domains.txt")
README_FILE = os.path.join(PWD, "README.md")
DB_FILE = os.path.join(PWD, "domain.db")

log = logging.getLogger("adblockfilters")


# ---------------------------------------------------------------- 工具 ----

def full_domain(fld: str, subdomain: str) -> str:
    """block_dict 以 (fld, subdomain) 两级存放，这里拼回完整域名"""
    return "%s.%s" % (subdomain, fld) if subdomain else fld


def is_pure_domain(s: str) -> bool:
    if not s or '.' not in s:
        return False
    if any(c in INVALID_CHARS or c.isspace() for c in s):
        return False
    if '..' in s or s.startswith(('-', '.')) or s.endswith('.'):
        return False
    return True


def analysis(address: str) -> Tuple[str, str]:
    """域名/公网 IP -> (fld, subdomain)。域名统一小写，IP 原样返回，fld=IP、子域为空"""
    address = address.lower()
    try:
        res = get_tld(address, fix_protocol=True, as_object=True)
        return res.fld, res.subdomain
    except Exception:
        pass
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        pass
    else:
        if ip.is_global and not ip.is_multicast:
            return address, ""
    raise ValueError('"%s": not domain or public ip' % address)


# ------------------------------------------------- 规则源（README.md）-----

class Rule(NamedTuple):
    name: str
    type: str
    url: str

    @property
    def filename(self) -> str:
        return self.name.replace(' ', '_') + '.txt'


MD_LINK_RE = re.compile(r'\[[^\]]*\]\((https?://[^\s)]+)\)')


def read_rules(filename: str) -> List[Rule]:
    """README.md 的表格就是规则源配置表；只取前三列（名称/类型/链接），
    其后的列一律忽略"""
    rule_list: List[Rule] = []
    with open(filename, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not (line.startswith('|') and line.endswith('|')):
                continue
            cells = [c.strip() for c in line[1:-1].split('|')]
            if len(cells) < 3:
                continue
            match = MD_LINK_RE.fullmatch(cells[2])
            if match:
                rule_list.append(Rule(cells[0], cells[1], match.group(1)))
    return rule_list


# ------------------------------------------------------------ 下载规则 ----

def download_rules(rule_list: List[Rule], path: str) -> List[str]:
    """并发下载上游规则，返回下载失败的源名列表（空列表表示全部成功）"""
    os.makedirs(path, exist_ok=True)

    async def _update():
        transport = httpx.AsyncHTTPTransport(retries=2)
        async with httpx.AsyncClient(timeout=TIMEOUT, transport=transport,
                                     follow_redirects=True) as client:
            return await asyncio.gather(
                *[_download_one(rule, path, client) for rule in rule_list])

    results = asyncio.run(_update())
    return [r.name for r, ok in zip(rule_list, results) if not ok]


async def _download_one(rule: Rule, path: str, client: httpx.AsyncClient) -> bool:
    file_name = os.path.join(path, rule.filename)
    file_download = file_name + '.download'
    try:
        if os.path.exists(file_download):
            os.remove(file_download)

        response = await client.get(rule.url)
        response.raise_for_status()
        # 只挡掉明显是错误页；GitHub 的 404 也是 text/plain，靠 raise_for_status
        content_type = response.headers.get("Content-Type", "")
        if "html" in content_type.lower():
            raise Exception("Content-Type[%s] error" % content_type)
        # 先落 .download 再改名，避免半个文件被当成有效源
        with open(file_download, 'wb') as f:
            f.write(response.content)
        os.replace(file_download, file_name)
        log.debug("%s: downloaded" % rule.name)
        return True
    except Exception as e:
        log.error('%s download failed: %s' % (rule.name, e))
        if os.path.exists(file_download):
            os.remove(file_download)
        return False


# ------------------------------------------------------------ 规则解析 ----

def parse_host_line(line: str) -> List[Tuple[str, str]]:
    """host 模式: 0.0.0.0 example.com [更多域名...]"""
    text = line.split('#', 1)[0].strip()
    if not text:
        return []
    parts = text.split()
    if len(parts) < 2 or parts[0] not in HOST_SINK_ADDRS:
        log.debug('"%s": not keep' % line)
        return []
    result = []
    for domain in parts[1:]:
        if domain in HOST_SKIP_DOMAINS or not is_pure_domain(domain):
            continue
        try:
            result.append(analysis(domain))
        except Exception as e:
            log.debug("%s" % e)
    return result


def parse_dns_line(line: str) -> List[Tuple[str, str]]:
    """dns 模式: ||domain^ / ||domain^| / ||domain 等域名级屏蔽规则"""
    text = line.split('#', 1)[0].strip()
    if not text or text.startswith(('!', '[')):
        return []
    if not text.startswith('||'):
        log.debug('"%s": not keep' % line)
        return []
    body = text[2:]
    if '$' in body:
        body, modifier = body.split('$', 1)
        if modifier != 'important':
            log.debug('"%s": not keep' % line)
            return []
    if body.endswith('|'):
        body = body[:-1]
    if body.endswith('^'):
        body = body[:-1]
    if not is_pure_domain(body):
        log.debug('"%s": not keep' % line)
        return []
    try:
        return [analysis(body)]
    except Exception as e:
        log.debug("%s" % e)
        return []


def parse_line(rule_type: str, line: str) -> List[Tuple[str, str]]:
    """把一行上游规则统一解析成 [(fld, subdomain), ...]"""
    if rule_type == 'host':
        return parse_host_line(line)
    if rule_type == 'dns':
        return parse_dns_line(line)
    return []


def parse_rule(rule: Rule, path: str) -> Dict[str, Set[str]]:
    """解析单个规则文件 -> {fld: {子域}}"""
    block_dict: Dict[str, Set[str]] = {}
    filename = os.path.join(path, rule.filename)
    if not os.path.exists(filename):
        return block_dict
    with open(filename, "r", encoding='utf-8', errors='replace') as f:
        for line in f:
            for fld, sub in parse_line(rule.type, line):
                block_dict.setdefault(fld, set()).add(sub)
    log.info("%s: block fld=%d" % (rule.name, len(block_dict)))
    return block_dict


def parse_rules(rule_list: List[Rule], path: str) -> Dict[str, Set[str]]:
    """解析所有上游规则，合并成 {fld: {subdomain}}"""
    block_dict: Dict[str, Set[str]] = {}
    for rule in rule_list:
        if rule.type not in RULE_TYPES:
            continue
        block = parse_rule(rule, path)
        for fld, subs in block.items():
            block_dict.setdefault(fld, set()).update(subs)
    return block_dict


# ---------------------------------------------------------------- 去重 ----

def _ancestors(subdomain: str) -> Iterable[str]:
    labels = subdomain.split('.')
    for k in range(1, len(labels)):
        yield '.'.join(labels[k:])


def dedupe_plan(block_dict: Dict[str, Set[str]]) -> Tuple[Dict[str, List[str]], Dict[str, List[str]]]:
    """按父域去重（不依赖活性信息）。

    返回 (kept_by_fld, covered)：covered[保留域] = 被它吸收掉的完整子域列表。
    活性检测阶段只有 kept 需要检测；covered 仅用于"死父域补测子域"。
    """
    kept_by_fld: Dict[str, List[str]] = {}
    covered: Dict[str, List[str]] = {}
    for fld, subs in block_dict.items():
        if '' in subs:
            kept_set = {''}
        else:
            kept_set = {
                sub for sub in subs
                if not any(parent in subs for parent in _ancestors(sub))
            }
        kept_by_fld[fld] = sorted(kept_set)
        for sub in subs:
            if sub in kept_set:
                continue
            parent = '' if '' in kept_set else next(
                (p for p in _ancestors(sub) if p in kept_set), None)
            if parent is not None:
                covered.setdefault(full_domain(fld, parent), []).append(
                    full_domain(fld, sub))
    return kept_by_fld, covered


def finalize(kept_by_fld: Dict[str, List[str]], dead: Set[str],
             child_dead: Set[str], covered: Dict[str, List[str]]) -> List[str]:
    """第二阶段：按检测结果产出最终清单。

    判死的域名原则上剔除；但父域已死而下面还有活着的子域时，父域要保留，
    否则会漏掉还能用起来的子域名。
    """
    domain_list: List[str] = []
    for fld in sorted(kept_by_fld.keys()):
        for subdomain in kept_by_fld[fld]:
            domain = full_domain(fld, subdomain)
            if domain not in dead:
                domain_list.append(domain)
            elif any(c not in child_dead for c in covered.get(domain, ())):
                domain_list.append(domain)
    return domain_list


def load_custom_domains() -> List[str]:
    """读取个人黑名单（custom_domains.txt，一行一个域名，# 为注释）。

    个人手工添加的条目优先级最高，且不参与活性检测，不会因某次检测抖动被剔除。
    """
    if not os.path.exists(CUSTOM_FILE):
        return []
    out, skipped = [], []
    with open(CUSTOM_FILE, encoding="utf-8") as f:
        for line in f:
            d = line.split("#", 1)[0].strip().lower()
            if not d:
                continue
            if not is_pure_domain(d):
                skipped.append(d)
                continue
            out.append(d)
    for d in skipped:
        log.warning("custom_domains.txt: 跳过非法行 %r", d)
    return sorted(set(out))


# ------------------------------------------------------------ 活性检测 ----

class DomainDB(object):
    """域名库：domain -> 是否判死 / 上次检测时间 / 解析记录。

    存成 release asset，避免每天对四十多万个域名全量探测一遍公共 DNS。
    只保存"保留域"（去重后）的检测结果。
    """

    __deleted = False   # 没有删除过记录就不需要 VACUUM

    def __init__(self, db_file: str):
        self.__table = "T_DOMAIN"
        self.__conn = None
        try:
            self.__conn = sqlite3.connect(db_file, timeout=30)
            # 探一下库是否可用：上一次上传的 asset 可能是坏的
            self.__conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
        except sqlite3.DatabaseError as e:
            # 库坏了不要跟着挂，删掉重建即可（第二天探测会全量重来一次）
            log.error("domain database broken (%s), recreate" % e)
            self.__safe_close()
            for suffix in ("", "-wal", "-shm", "-journal"):
                try:
                    os.remove(db_file + suffix)
                except OSError:
                    pass
            self.__conn = sqlite3.connect(db_file, timeout=30)
        self.__init_db()

    def __safe_close(self):
        try:
            if self.__conn:
                self.__conn.close()
        except Exception:
            pass
        self.__conn = None

    def close(self):
        if self.__deleted:
            self.__execute('VACUUM')
        self.__safe_close()

    def __execute(self, sql: str):
        try:
            return self.__conn.execute(sql)
        except sqlite3.DatabaseError as e:
            log.exception(e)
            return None

    def __init_db(self):
        rows = self.__execute("SELECT name FROM sqlite_master WHERE type='table'")
        if rows and self.__table in [r[0] for r in rows]:
            return
        # 库刚探过是好的，这里直接用 connection 执行，出错就让它响亮地失败
        self.__conn.execute(
            'CREATE TABLE %s ('
            '  ID INTEGER PRIMARY KEY,'
            '  domain TEXT NOT NULL,'
            '  isBlock INTEGER NOT NULL CHECK (isBlock IN (0, 1)) DEFAULT 0,'
            '  timeStamp INTEGER NOT NULL,'
            '  ipList TEXT'
            ')' % self.__table)
        self.__conn.execute(
            'CREATE UNIQUE INDEX INDEX_%s_UNIQUE on %s (domain)'
            % (self.__table, self.__table))
        self.__conn.execute(
            'CREATE INDEX index_%s on %s (isBlock, timeStamp, domain)'
            % (self.__table, self.__table))
        self.__conn.commit()

    def get_all(self) -> List[Tuple]:
        rows = self.__execute(
            "SELECT domain, isBlock, timeStamp, ipList FROM %s" % self.__table)
        if not rows:
            return []
        return list(rows)

    def update_all(self, rows: List[Tuple], batch_size=500):
        sql = ("INSERT INTO %s (domain, isBlock, timeStamp, ipList) "
               "VALUES (?, ?, ?, ?) "
               "ON CONFLICT(domain) DO UPDATE SET "
               "isBlock=excluded.isBlock, timeStamp=excluded.timeStamp, "
               "ipList=excluded.ipList" % self.__table)
        try:
            for i in range(0, len(rows), batch_size):
                self.__conn.executemany(sql, rows[i:i + batch_size])
            self.__conn.commit()
        except sqlite3.DatabaseError as e:
            log.exception(e)

    def delete_batch(self, domains: List[str], batch_size=500):
        self.__deleted = True
        for i in range(0, len(domains), batch_size):
            batch = domains[i:i + batch_size]
            placeholders = ','.join(['?'] * len(batch))
            self.__conn.execute(
                "DELETE FROM %s WHERE domain IN (%s)" % (self.__table, placeholders),
                batch)
        self.__conn.commit()


class DomainState(object):
    """单个域名的检测状态（内存对象，变化后才落库）"""
    __slots__ = ("domain", "is_block", "ts", "ip_list", "dirty")

    def __init__(self, domain: str, is_block: Optional[int] = None,
                 ts: Optional[int] = None, ip_list: Optional[str] = None):
        self.domain = domain
        if ts is None:
            self.is_block, self.ts, self.ip_list, self.dirty = False, int(time.time()), [], True
        else:
            self.is_block, self.ts, self.dirty = bool(is_block), ts, False
            self.ip_list = ip_list.split(',') if ip_list else []

    def set_ips(self, ip_list: List[str]):
        self.ip_list = list(ip_list)
        self.is_block = not self.ip_list
        self.ts = int(time.time())
        self.dirty = True

    def to_tuple(self) -> Tuple:
        return (self.domain, int(self.is_block), self.ts,
                ','.join(map(str, self.ip_list)) if self.ip_list else None)


async def _resolve(resolver, domain: str) -> List[str]:
    """A/AAAA 都拿不到记录（或只有 0.0.0.0/::）就算死"""
    ip_list: List[str] = []
    for rdtype in ("A", "AAAA"):
        try:
            answer = await resolver.resolve(qname=domain, rdtype=rdtype)
            ip_list.extend(
                ip for ip in (str(item) for item in answer)
                if ip not in ("0.0.0.0", "::"))
        except dns.resolver.NoAnswer:
            log.debug('"%s" (%s): no answer' % (domain, rdtype))
        except dns.resolver.NXDOMAIN:
            log.debug('"%s" (%s): nxdomain' % (domain, rdtype))
        except Exception as e:
            log.debug('"%s" (%s): %s' % (domain, rdtype, e))
    return ip_list


async def _resolve_all(domains: List[str]) -> Dict[str, List[str]]:
    resolver = dns.asyncresolver.Resolver()
    resolver.nameservers = NAMESERVERS
    resolver.port = PORT
    resolver.lifetime = 10
    resolver.timeout = 5
    semaphore = asyncio.Semaphore(MAX_TASK)

    async def _one(domain: str):
        async with semaphore:
            return domain, await _resolve(resolver, domain)

    pairs = await asyncio.gather(*[_one(d) for d in domains])
    return dict(pairs)


def probe_only(domains: Iterable[str]) -> Set[str]:
    """不落库的探测（用于死父域的被吸收子域），返回已死集合"""
    domains = list(domains)
    if not domains:
        return set()
    log.debug("probe without db: %d" % len(domains))
    results = asyncio.run(_resolve_all(domains))
    return {d for d, ips in results.items() if not ips}


def check_liveness(domains: Iterable[str], db_file: str) -> Set[str]:
    """对保留域做存活检测，返回已死的集合。

    判死口径：A 和 AAAA 都拿不到记录就算死，包含 NXDOMAIN、NOERROR-NODATA，
    以及 SERVFAIL / 超时等查不动的情况（GitHub 出口 IP 被公共 DNS 限流时
    会批量出现，此时域名事实上也联不通，判死是符合预期的）。
    代价是限流期间会误剔一部分域名，但判死的域名下次运行就会复测，只影响一天。
    """
    states: Dict[str, DomainState] = {d: DomainState(d) for d in domains}
    db = DomainDB(db_file)
    try:
        # 合并上次的结果：拿到旧状态，并找出已经从上游消失的域名
        stale: List[str] = []
        for row in db.get_all():
            if row[0] in states:
                states[row[0]] = DomainState(row[0], row[1], row[2], row[3])
            else:
                stale.append(row[0])
        log.debug("domain dict: %d, stale: %d" % (len(states), len(stale)))

        # 判死的(无记录)每次复测；有记录的按 RETEST_ALIVE 复测
        now = int(time.time())
        need = [s for s in states.values()
                if not s.ip_list or now - s.ts > RETEST_ALIVE]
        if need:
            log.info("resolve domains: %d" % len(need))
            results = asyncio.run(_resolve_all([s.domain for s in need]))
            for s in need:
                s.set_ips(results[s.domain])

        dead = {d for d, s in states.items() if s.is_block}
        log.info("dead domains: %d / %d" % (len(dead), len(states)))

        changed = [s.to_tuple() for s in states.values() if s.dirty]
        if changed:
            db.update_all(changed)
        if stale:
            db.delete_batch(stale)
        return dead
    finally:
        db.close()


# ---------------------------------------------------------------- 产出 ----

def count_dat(path: str) -> int:
    """解析 adblockgeodata.dat，返回 entry 内的域名条数（check_count 用）"""
    with open(path, "rb") as f:
        data = f.read()

    def varint(i: int) -> Tuple[int, int]:
        val = shift = 0
        while True:
            b = data[i]
            i += 1
            val |= (b & 0x7F) << shift
            if not b & 0x80:
                return val, i
            shift += 7

    # 顶层只有一个 GeoSite entry（field 1），内含 repeated Domain（field 2）
    _, i = varint(0)
    entry_len, i = varint(i)
    end = i + entry_len
    count = 0
    while i < end:
        tag, i = varint(i)
        size, i = varint(i)
        if tag == 0x12:
            count += 1
        i += size
    return count


def check_count(count: int):
    """和上次产出的域名数比较，缩水/暴涨超过阈值就中止"""
    try:
        old = count_dat(DAT_FILE)
    except (OSError, ValueError, IndexError):
        return
    if old and not MIN_RATIO * old <= count <= MAX_RATIO * old:
        raise SystemExit("refuse to write: %d domains, last run had %d" % (count, old))


def generate(block_list: List[str]):
    """产出 dae 成品 adblockgeodata.dat（GeoSiteList{entry{country_code=1:"ads", domain=2:[...]}}）"""
    log.info("generate adblock: %d domains (dae)" % len(block_list))
    parts = [_ld(1, b"ads")]
    for d in block_list:
        parts.append(_ld(2, _domain_msg(d)))
    tmp_file = DAT_FILE + ".tmp"
    with open(tmp_file, "wb") as f:
        f.write(_ld(1, b"".join(parts)))
    os.replace(tmp_file, DAT_FILE)


# ---- v2fly geosite protobuf 编码，供 dae qname(ext:"adblockgeodata.dat:ads") 加载 ----

def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _ld(field: int, payload: bytes) -> bytes:
    return _varint((field << 3) | 2) + _varint(len(payload)) + payload


def _domain_msg(name: str) -> bytes:
    # Domain{ type=1: DOMAIN(2) 子域匹配, value=2: name }
    return _varint((1 << 3) | 0) + _varint(2) + _ld(2, name.encode())


# ---------------------------------------------------------------- 主流程 ----

def refresh(skip_check: bool = False):
    rule_list = read_rules(README_FILE)

    # 1. 下载上游规则（任一源失败即中止，不产出缺源的残次列表）
    failed = download_rules(rule_list, RULES_DIR)
    if failed:
        raise SystemExit("download failed: %s" % ", ".join(failed))

    # 2. 解析成 {fld: {subdomain}}
    block_dict = parse_rules(rule_list, RULES_DIR)
    log.info("parsed: fld=%d, domains=%d"
             % (len(block_dict), sum(len(s) for s in block_dict.values())))

    # 3. 先按父域去重，再对保留域做活性检测
    kept_by_fld, covered = dedupe_plan(block_dict)
    kept_all = [full_domain(f, s) for f, subs in kept_by_fld.items() for s in subs]
    log.info("deduped: keep %d domains" % len(kept_all))

    if skip_check:
        log.warning("--skip-check: 跳过活性检测")
        dead: Set[str] = set()
        child_dead: Set[str] = set()
    else:
        dead = check_liveness(kept_all, DB_FILE)
        # 死掉的保留域：补测被它吸收的子域，只要还有一个活的子域，父域就得保留
        extra = sorted({c for d in dead for c in covered.get(d, ())})
        child_dead = probe_only(extra)

    # 4. 剔除死域名
    block_list = finalize(kept_by_fld, dead, child_dead, covered)

    # 5. 合并个人黑名单（不参与活性检测）
    custom = load_custom_domains()
    if custom:
        log.info("custom blacklist merged: %d domains" % len(custom))
        block_list = sorted(set(block_list) | set(custom))

    # 6. 产出
    check_count(len(block_list))
    generate(block_list)


def main():
    parser = argparse.ArgumentParser(description="adblockfilters 单文件流水线")
    parser.add_argument("-v", "--verbose", action="count", default=0,
                        help="提高日志级别（-v INFO, -vv DEBUG）")
    parser.add_argument("--skip-check", action="store_true",
                        help="跳过活性检测（不需要 smartdns），只跑解析/去重/产出")
    args = parser.parse_args()

    level = logging.ERROR
    if args.verbose == 1:
        level = logging.INFO
    elif args.verbose >= 2:
        level = logging.DEBUG
    logging.basicConfig(level=level, format="%(levelname)s %(message)s", stream=sys.stderr)

    refresh(skip_check=args.skip_check)


if __name__ == '__main__':
    main()
