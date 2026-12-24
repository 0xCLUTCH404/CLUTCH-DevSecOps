import pathlib,sys
def scan(root):
 return [str(p) for p in pathlib.Path(root).rglob('*') if p.is_file() and '.git' not in p.parts and p.suffix in {'.txt','.pem','.key','.env'} and b'-----BEGIN '+b'PRIVATE KEY-----' in p.read_bytes()]
if __name__=='__main__':
 hits=scan(sys.argv[1]);print(*hits,sep='\n');sys.exit(bool(hits))
