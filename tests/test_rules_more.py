from hexforge_map.detect.rules import scan_file
from hexforge_map.walker import walk


def ids_of(root):
    out = {}
    for f in walk(root):
        for x in scan_file(f):
            out.setdefault(x.rule_id, []).append(x)
    return out


def test_go_rules(make_repo):
    root = make_repo({"svc/handler.go": '''
        package svc

        func h(w http.ResponseWriter, r *http.Request) {
            q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", r.URL.Query().Get("name"))
            db.Query(q)
            exec.Command("sh", "-c", "convert "+r.FormValue("f")).Run()
            os.ReadFile(filepath.Join("/data", r.URL.Query().Get("file")))
            http.Get(r.URL.Query().Get("url"))
            tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
        }
    '''})
    ids = ids_of(root)
    for rule in ("sql-sprintf-go", "command-exec-go", "path-traversal-more", "ssrf-more", "tls-verify-off-more"):
        assert rule in ids, rule


def test_java_rules(make_repo):
    root = make_repo({"src/main/java/A.java": '''
        class A {
            List<User> find(String name) {
                return em.createQuery("SELECT u FROM User u WHERE u.name = '" + name + "'").getResultList();
            }
            void run(String f) throws Exception { Runtime.getRuntime().exec("convert " + f); }
            Object read(InputStream in) throws Exception { return new ObjectInputStream(in).readObject(); }
            void sec(HttpSecurity http) throws Exception { http.csrf().disable(); }
        }
    '''})
    ids = ids_of(root)
    for rule in ("sql-concat-more", "command-exec-java", "unsafe-deserialize-more", "csrf-disabled"):
        assert rule in ids, rule


def test_php_rules(make_repo):
    root = make_repo({"app/legacy.php": '''
        <?php
        $r = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $_GET['id']);
        include($_GET['page'] . ".php");
        system("ping -c 1 " . $host);
        $data = unserialize($_COOKIE['cart']);
        echo $_GET['q'];
        User::create($request->all());
    '''})
    ids = ids_of(root)
    for rule in ("sql-interpolation-php", "file-include-php", "command-exec-php", "unsafe-deserialize-more",
                 "xss-more", "mass-assignment"):
        assert rule in ids, rule
    assert ids["file-include-php"][0].severity == "critical"


def test_ruby_rules(make_repo):
    root = make_repo({"app/controllers/search_controller.rb": '''
        class SearchController < ApplicationController
          skip_before_action :verify_authenticity_token
          def index
            @users = User.where("name = '#{params[:q]}'")
            system("grep #{params[:q]} log.txt")
            open(params[:url])
            User.create(params.permit!)
          end
        end
    '''})
    ids = ids_of(root)
    for rule in ("sql-interpolation-rb", "command-exec-rb", "kernel-open-rb", "mass-assignment", "csrf-disabled"):
        assert rule in ids, rule


def test_safe_code_stays_quiet(make_repo):
    root = make_repo({
        "ok.go": '''
            package ok
            func h() { db.Query("SELECT * FROM users WHERE id = $1", id) }
        ''',
        "ok.rb": '''
            User.where("name = ?", params[:q])
            system("ls", dir)
        ''',
        "ok.php": '''
            <?php
            $users = DB::select('select * from users where id = ?', [$id]);
        ''',
    })
    assert ids_of(root) == {}
