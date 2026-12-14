from hexforge_map.detect.routes import _auth_of
from hexforge_map.detect.rules import scan_file
from hexforge_map.detect.stack import detect_stack
from hexforge_map.walker import walk


def test_manifests_for_go_maven_packagist_rubygems(make_repo):
    root = make_repo({
        "go/go.mod": """
            module example.com/shop

            go 1.22

            require (
                github.com/gin-gonic/gin v1.9.1
                github.com/lib/pq v1.10.9
            )
        """,
        "java/pom.xml": """
            <project>
              <properties><jjwt.version>0.11.5</jjwt.version></properties>
              <dependencies>
                <dependency>
                  <groupId>org.springframework.boot</groupId>
                  <artifactId>spring-boot-starter-web</artifactId>
                </dependency>
                <dependency>
                  <groupId>io.jsonwebtoken</groupId>
                  <artifactId>jjwt-api</artifactId>
                  <version>${jjwt.version}</version>
                </dependency>
              </dependencies>
            </project>
        """,
        "php/composer.json": '{"require": {"laravel/framework": "^10.0", "stripe/stripe-php": "^13"}}',
        "rb/Gemfile.lock": """
            GEM
              remote: https://rubygems.org/
              specs:
                rails (7.1.2)
                devise (4.9.3)

            PLATFORMS
              ruby
        """,
    })
    stack = detect_stack(list(walk(root)))
    assert {"Gin", "Spring Boot", "Laravel", "Ruby on Rails"} <= stack.frameworks
    assert {"Go", "Java/Kotlin", "PHP", "Ruby"} <= stack.languages
    pkgs = {(e, n, v) for e, n, v, _m in stack.packages}
    assert ("Go", "github.com/gin-gonic/gin", "1.9.1") in pkgs
    assert ("Maven", "io.jsonwebtoken:jjwt-api", "0.11.5") in pkgs
    assert ("RubyGems", "rails", "7.1.2") in pkgs
    assert "postgres" in stack.datastores and "stripe" in stack.externals


def test_optional_auth_is_not_auth():
    assert _auth_of("users.AuthMiddleware(false)")[0] == "no"
    assert _auth_of("users.AuthMiddleware(true)")[0] == "yes"


def test_minified_bundle_and_commented_secret_are_quiet(make_repo):
    bundle = "var a=1;" + ";".join(f"x{i}.innerHTML=y{i}" for i in range(400))
    root = make_repo({
        "public/js/app.js": bundle,
        "config/initializers/devise.rb": "# config.secret_key = 'b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1'\n",
    })
    assert [x for f in walk(root) for x in scan_file(f)] == []
