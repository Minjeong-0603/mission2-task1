# door_hacking.py
# 표준 라이브러리만 사용: itertools, string, time, zipfile, multiprocessing
import itertools
import string
import time
import zipfile
import multiprocessing as mp
from typing import Iterable, Tuple

# -------- 설정 --------
CHARSET = string.digits + string.ascii_lowercase  # 0-9a-z (36)
PASS_LEN = 6
PROCESSES = max(2, mp.cpu_count() - 1)
PROGRESS_EVERY_SEC = 5.0
BATCH = 10_000  # 시도 횟수 배치 반영 단위

# 우선 탐색할 "마스크(패턴)" 목록
# d=숫자, l=소문자. 먼저 이 순서대로 시도해 보고, 그래도 못 찾으면 전체 전수조사로 확장.
MASKS = [
    'dddddd', 'llllll',
    'lllldd', 'ddllll',
    'lllddd', 'dddlll',
    'lldddd', 'ddddll',
]

# -------- 유틸 --------
def pick_first_file(zf: zipfile.ZipFile) -> str:
    for name in zf.namelist():
        if not name.endswith('/'):
            return name
    return zf.namelist()[0]

def charset_for_token(tok: str) -> str:
    if tok == 'd':
        return string.digits
    if tok == 'l':
        return string.ascii_lowercase
    return CHARSET

def mask_product(mask: str) -> Iterable[str]:
    """마스크(예: 'lllddd')에 맞는 모든 후보 생성."""
    pools = [charset_for_token(tok) for tok in mask]
    for tup in itertools.product(*pools):
        yield ''.join(tup)

def base36_to_str(n: int, length: int) -> str:
    """정수 → base36 고정 길이 문자열(0 패딩)."""
    chars = CHARSET
    out = []
    for _ in range(length):
        n, r = divmod(n, 36)
        out.append(chars[r])
    return ''.join(reversed(out))

def range_product(start_idx: int, end_idx: int) -> Iterable[str]:
    """전체 공간 36^PASS_LEN에서 [start_idx, end_idx) 구간만 생성."""
    for i in range(start_idx, end_idx):
        yield base36_to_str(i, PASS_LEN)

def try_password_once(zf: zipfile.ZipFile, member: str, pwd_text: str) -> bool:
    """열어둔 ZIP과 멤버를 이용해 1바이트만 읽어 판정."""
    try:
        with zf.open(member, 'r', pwd=pwd_text.encode('utf-8')) as fh:
            fh.read(1)
        return True
    except Exception:
        return False

# -------- 워커 --------
def worker_mask(zf_path: str, member: str, masks: Iterable[str],
                found_flag: mp.Event, attempts_shared: mp.Value) -> str | None:
    """마스크 목록을 순서대로 탐색."""
    local_attempts = 0
    with zipfile.ZipFile(zf_path, 'r') as zf:
        for mask in masks:
            if found_flag.is_set():
                break
            for pwd in mask_product(mask):
                if found_flag.is_set():
                    break
                local_attempts += 1
                if local_attempts % BATCH == 0:
                    with attempts_shared.get_lock():
                        attempts_shared.value += BATCH
                if try_password_once(zf, member, pwd):
                    # 배치 잔여분 반영
                    remainder = local_attempts % BATCH
                    if remainder:
                        with attempts_shared.get_lock():
                            attempts_shared.value += remainder
                    found_flag.set()
                    return pwd
    # 잔여 반영
    remainder = local_attempts % BATCH
    if remainder:
        with attempts_shared.get_lock():
            attempts_shared.value += remainder
    return None

def worker_range(zf_path: str, member: str, start_idx: int, end_idx: int,
                 found_flag: mp.Event, attempts_shared: mp.Value) -> str | None:
    """연속된 정수 구간으로 전수조사(공정한 분할)."""
    local_attempts = 0
    with zipfile.ZipFile(zf_path, 'r') as zf:
        for pwd in range_product(start_idx, end_idx):
            if found_flag.is_set():
                break
            local_attempts += 1
            if local_attempts % BATCH == 0:
                with attempts_shared.get_lock():
                    attempts_shared.value += BATCH
            if try_password_once(zf, member, pwd):
                remainder = local_attempts % BATCH
                if remainder:
                    with attempts_shared.get_lock():
                        attempts_shared.value += remainder
                found_flag.set()
                return pwd
    remainder = local_attempts % BATCH
    if remainder:
        with attempts_shared.get_lock():
            attempts_shared.value += remainder
    return None

# -------- 메인 --------
def unlock_zip(zf_path: str = 'emergency_storage_key.zip') -> str | None:
    start = time.time()
    print('=== ZIP 암호 해제 시작 ===')
    print(f'- 대상 파일: {zf_path}')
    print(f'- 문자 집합: 0-9a-z (36), 길이: {PASS_LEN}')
    print(f'- 프로세스: {PROCESSES}개, 진행표시: {PROGRESS_EVERY_SEC}s 간격')
    print('------------------------------------', flush=True)

    # ZIP/멤버 확인
    try:
        with zipfile.ZipFile(zf_path, 'r') as zf:
            if not zf.namelist():
                print('[오류] ZIP 안에 파일이 없습니다.')
                return None
            member = pick_first_file(zf)
    except FileNotFoundError:
        print('[오류] ZIP 파일을 찾을 수 없습니다.')
        return None
    except zipfile.BadZipFile:
        print('[오류] 손상되었거나 ZIP 형식이 아닙니다.')
        return None
    except Exception as exc:
        print(f'[오류] ZIP 점검 중 예외: {exc}')
        return None

    manager = mp.Manager()
    found_flag = manager.Event()
    attempts_shared = mp.Value('Q', 0)
    result_queue = manager.Queue()

    # 1단계: 마스크 우선 탐색 (모든 마스크를 프로세스에 골고루 배분)
    masks_per_proc = [[] for _ in range(PROCESSES)]
    for i, m in enumerate(MASKS):
        masks_per_proc[i % PROCESSES].append(m)

    procs = []
    for ms in masks_per_proc:
        if not ms:
            continue
        p = mp.Process(target=lambda mlist: _mask_runner(zf_path, member, mlist, found_flag, attempts_shared, result_queue),
                       args=(ms,))
        procs.append(p)
        p.start()

    _monitor(procs, attempts_shared, start)

    found = _drain_result(result_queue)
    if found:
        _finalize(found, attempts_shared.value, start)
        return found

    # 2단계: 전체 전수조사 (연속 구간 등분)
    total = 36 ** PASS_LEN
    chunk = total // PROCESSES
    ranges: list[Tuple[int, int]] = []
    for i in range(PROCESSES):
        s = i * chunk
        e = (i + 1) * chunk if i < PROCESSES - 1 else total
        ranges.append((s, e))

    procs = []
    for s, e in ranges:
        p = mp.Process(target=lambda a, b: _range_runner(zf_path, member, a, b, found_flag, attempts_shared, result_queue),
                       args=(s, e))
        procs.append(p)
        p.start()

    _monitor(procs, attempts_shared, start)

    found = _drain_result(result_queue)
    _finalize(found, attempts_shared.value, start)
    return found

# ---- 헬퍼 러너/모니터 ----
def _mask_runner(zf_path, member, masks, found_flag, attempts_shared, q):
    pwd = worker_mask(zf_path, member, masks, found_flag, attempts_shared)
    if pwd:
        q.put(pwd)

def _range_runner(zf_path, member, s, e, found_flag, attempts_shared, q):
    pwd = worker_range(zf_path, member, s, e, found_flag, attempts_shared)
    if pwd:
        q.put(pwd)

def _monitor(procs, attempts_shared, start):
    last = time.time()
    try:
        while any(p.is_alive() for p in procs):
            now = time.time()
            if now - last >= PROGRESS_EVERY_SEC:
                with attempts_shared.get_lock():
                    attempts = attempts_shared.value
                print(f'[진행] 시도: {attempts:,}회, 경과: {now - start:.1f}s', flush=True)
                last = now
            time.sleep(0.1)
    finally:
        for p in procs:
            if p.is_alive():
                p.terminate()
        for p in procs:
            p.join()

def _drain_result(q):
    try:
        return q.get_nowait()
    except Exception:
        return None

def _finalize(found, attempts, start):
    elapsed = time.time() - start
    print('------------------------------------')
    if found:
        print(f'[성공] 비밀번호: "{found}"')
        print(f'[요약] 총 시도: {attempts:,}회, 총 경과: {elapsed:.1f}s')
        try:
            with open('password.txt', 'w', encoding='utf-8') as f:
                f.write(found + '\n')
        except Exception as exc:
            print(f'[경고] 비밀번호 저장 실패: {exc}')
    else:
        print(f'[실패] 가능한 조합에서 비밀번호를 찾지 못했습니다. (시도: {attempts:,}회, 경과: {elapsed:.1f}s)')

# ---- 실행 ----
if __name__ == '__main__':
    unlock_zip('emergency_storage_key.zip')
