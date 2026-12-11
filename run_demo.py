"""Run legacy and new tests in fresh runtime roots; retain real output as evidence."""
import datetime
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parent

def main():
    evidence=ROOT/'docs'/'evidence';evidence.mkdir(parents=True,exist_ok=True)
    suite=[('CA','tests/test_ca.py'),('Storage','tests/test_store.py'),
           ('TLS chat','tests/test_end_to_end.py'),('HTTPS portal','tests/test_web.py'),
           ('Security & concurrency','tests/test_security.py'),('Desktop UI','tests/test_gui.py')]
    result=[]
    run=datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    for label,script in suite:
        with tempfile.TemporaryDirectory(prefix='secureauth-test-') as directory:
            env=dict(os.environ,SECUREAUTH_HOME=directory,SECUREAUTH_DEMO='1',PYTHONUTF8='1')
            print('\n'+label,flush=True)
            completed=subprocess.run([sys.executable,'-X','utf8',str(ROOT/script)],cwd=ROOT,env=env,
                                     stdout=subprocess.PIPE,stderr=subprocess.STDOUT,encoding='utf-8',timeout=180)
            print(completed.stdout,flush=True)
            path=evidence/(run+'-'+Path(script).stem+'.log');path.write_text(completed.stdout,encoding='utf-8')
            result.append({'suite':label,'exit_code':completed.returncode,'log':path.name})
    report={'run':run,'python':sys.version.split()[0],'suites':result,'passed':all(r['exit_code']==0 for r in result)}
    (evidence/'latest-tests.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('全部套件通过' if report['passed'] else '存在失败，见 docs/evidence/latest-tests.json')
    return 0 if report['passed'] else 1

if __name__=='__main__':sys.exit(main())
