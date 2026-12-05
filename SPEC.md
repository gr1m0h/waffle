# wafgap 仕様書

- 版: 0.2（ドラフト）
- 更新日: 2026-12-01
- 状態: 検討中

## 1. 概要

wafgap は、AWS WAF（WAFv2）の Web ACL について「**このリクエストはどのルールで止まるのか**」「**誰に何が開いているのか**」を手元で確かめるための小さな CLI である。

Terraform や外部のルール管理サービスを置き換えず、それらの間に残っている「Web ACL 全体としての評価」という隙間だけを埋める。ecspresso や lambroll と同じく、単機能で、AWS API の形をそのまま扱い、Terraform とは参照で連携する道具を目指す。

できること:

| コマンド | 答える問い |
|---|---|
| `render` | 外部管理のルールも含めて、実際にどの順で評価されるか |
| `exposure` | どの送信元から、どのパスが、どこまで届くか（公開範囲） |
| `diff` | 2 つの構成（変更前後、Terraform と実態）で、評価順と公開範囲がどう変わるか |
| `test` | 指定したリクエストが期待どおりのルールで止まるか。変形して境界を突く（`--mutate`） |
| `replay` | 実際の通信ログを新しい構成で評価すると、判定が変わるリクエストはどれか |
| `lint` | 変換漏れや正規表現の穴など、静的に分かる懸念 |

## 2. 解決したい課題

### 2.1 Web ACL 全体を見ている者がいない

| 担い手 | 見ているもの |
|---|---|
| Terraform | 自分が持つ Rule Group の中身。外部サービスと共存する構成では Web ACL のルールを `ignore_changes` で見ていない |
| 外部のルール管理サービス | 自分のルールの中身 |
| AWS | すべての実態。ただし人が読める形ではない |
| レビュアー | 上の 3 つを頭の中で合成している |

レビューで確認したいこと（例: 「IP 制限の例外として許可したパスは、許可リスト外から届くか」「トラバーサルで管理 API に届かないか」「手動で置いたルールはもう消えたか」）は、すべて Web ACL 全体の評価に関する問いであり、どの担い手も答えてくれない。

### 2.2 テストケースを人が思いつけない

セキュリティに詳しくない人が WAF ルールを書いたとき、エンコード、トラバーサル、大文字小文字といった攻撃側の観点でテストを書くことは期待できない。

wafgap では役割を次のように分ける。

- **人が答えるのは、業務の知識で判断できることだけ。** 「このパスを許可リスト外に見せてよいか」「普段どんなリクエストが来るか」。
- **攻撃の知識はツールが持つ。** 境界を突く入力の生成、ログからの再生、確認すべきケースの提案。

### 2.3 CI に入れられない環境がある

Terraform の plan を CI（tfaction 等）でしか作れない、CI に手順を足せない、といった環境でも、レビューする人の手元だけで使えなければならない。

## 3. 設計原則

1. **AWS API の形が唯一のデータ形式。** `GetWebACL` / `GetRuleGroup` の JSON をそのまま内部で扱う。独自の中間表現は作らない。スナップショットも AWS CLI の出力をそのまま受け付ける。
2. **Terraform を置き換えない。** HCL・plan・state は「AWS の実態に重ねる変更」として読むだけ。state は [tfstate-lookup](https://github.com/fujiwara/tfstate-lookup) で参照する。
3. **AWS に書き込まない。** 必要な権限は読み取りのみ。
4. **足りないものがあっても動く。** 権限や入力が揃っていない部分は「評価できない」と明示して件数を出し、残りを評価する。
5. **人に書かせない順に価値を出す。** 公開範囲の一覧（書かなくてよい）→ 自動変形 → ログ再生 → 提案 → 手書きテスト。
6. **秘匿値を出さない。** アカウント ID、IP アドレス、ARN は既定でマスクする。

## 4. スコープ

### 対象

- Web ACL、Rule Group、Regex Pattern Set、IP Set
- マネージドルールグループや外部サービスのルール（中身は評価せず、「そこまで届く」として扱う）
- Terraform（OpenTofu を含む）の `aws_wafv2_web_acl` / `aws_wafv2_rule_group` / `aws_wafv2_regex_pattern_set` と、WAF の data source

### 対象外

- マネージドルールや販売ルールの中身の評価（公開されていないため）
- SQLi / XSS 検知文の厳密な再現（§7.4）
- 実環境へのリクエスト送信（GoTestWAF 等に任せる）
- ルールの自動修正、AWS への適用
- WAF Classic（v1）

## 5. 構成の組み立て

wafgap が評価する対象を「構成」と呼ぶ。構成は**土台**に**重ね合わせ**を載せて作る。

```
  土台（Web ACL の評価順を決める）        重ね合わせ（Rule Group などの中身を差し替える）
  ┌──────────────────────────┐           ┌───────────────────────────────┐
  │ --live      AWS の実態     │    ＋     │ --hcl [--ref REF]  限定版 HCL │
  │ --snapshot  JSON ファイル  │           │ --plan FILE        plan JSON  │
  │ （なし）    Rule Group 単体│           │ --state SRC        state      │
  └──────────────────────────┘           └───────────────────────────────┘
                         ↓
                 構成（Web ACL の JSON 一式）→ 各コマンド
```

### 5.1 土台

| 指定 | 内容 | 必要なもの |
|---|---|---|
| `--live` | `GetWebACL` と参照先（Rule Group、Regex Pattern Set、IP Set）を取得 | WAF の読み取り権限 |
| `--snapshot FILE` | `aws wafv2 get-web-acl` 等の出力を保存したもの。参照先も同じディレクトリに置ける | なし |
| 指定なし | 重ね合わせの Rule Group だけを評価する。Web ACL 全体の順序は「不明」 | なし |

`GetWebACL` の結果には IP Set のアドレスは含まれない（ARN 参照のみ）ため、スナップショットは権限を持つ人が取得して受け渡してよい。

### 5.2 重ね合わせ

| 指定 | 内容 | 主な場面 |
|---|---|---|
| `--hcl` | 作業ディレクトリの HCL を限定的に評価（§6）。`--ref` で git の任意の ref を読む | 手元 |
| `--plan FILE` | `terraform show -json` の出力。`resource_changes[].change.after` を使う | CI、手元で plan が取れる場合 |
| `--state SRC` | `terraform show -json` の出力、または tfstate-lookup が扱える URL（`s3://...` など） | apply 後の確認、定期実行 |

### 5.3 土台と重ね合わせの対応づけ

Terraform のリソースと AWS 上のリソースは**名前で**対応づける。

- `aws_wafv2_rule_group` の `name` → 土台の Web ACL が参照している Rule Group のうち同名のもの
- `aws_wafv2_web_acl` の `name` → 土台の Web ACL
- 名前が評価できない、または対応先が見つからない場合は警告し、その Rule Group を「重ね合わせなし（土台のまま）」で評価する

Web ACL のルールが `lifecycle { ignore_changes = [rule] }` の場合、**Web ACL のルール一覧は土台を正とし、Terraform 側の `rule` は重ねない**。これにより、外部サービスや手動で置かれたルールを含めた実際の順序で評価できる。

### 5.4 設定ファイル `wafgap.yml`

Terraform の作業ディレクトリ（または任意の場所）に置く。

```yaml
version: 1
web_acl:
  name: example-web-acl
  scope: CLOUDFRONT          # CLOUDFRONT のとき region は us-east-1 固定
  region: us-east-1
terraform:
  dir: .                     # HCL を読むディレクトリ
  state: s3://example-tfstate/path/to/terraform.tfstate   # 任意
external_rules:              # 中身を評価しないルールの表示名（任意）
  - match: "^WafCharm"       # ルール名の正規表現
    label: 外部管理ルール
origin:                      # オリジンの解釈（§9.3）
  case_sensitive: true
  decodes_encoded_slash: false
protected_paths:             # 変形の到達先として使うパス（任意）
  - /admin
  - /api/session
```

## 6. 限定版 HCL

### 6.1 方針

汎用の Terraform 評価器は作らない。WAF のルールは条件をリテラルで書き下すことが多いため、WAF のリソースだけを読む限定版で大半を扱えるという前提に立つ。読めないものは「不明」として明示し、plan を使う経路（CI 等）に委ねる。

### 6.2 対象と評価範囲

- 対象リソース: `aws_wafv2_rule_group`、`aws_wafv2_web_acl`、`aws_wafv2_regex_pattern_set`、`data "aws_wafv2_ip_set"`、`data "aws_wafv2_regex_pattern_set"`
- 評価するもの: リテラル、`locals`、同じディレクトリ内のリソース属性の参照、純粋な組み込み関数
- 評価しないもの: `dynamic`、`for_each`、`count`、モジュール、変数（`--var` で与えた値とデフォルト値は使う）、ファイル I/O を伴う関数

ネストブロック形式（snake_case）を AWS API の JSON（PascalCase）に変換する対応表を持つ。

### 6.3 値の解決順

評価できない参照は次の順で解決を試み、どこで解決したかを出力に残す。

1. HCL のリテラル、`locals`、同じディレクトリ内のリソース参照
2. 名前がリテラルの WAF の data source を、土台（`--live` / `--snapshot`）から名前で引く
3. state から引く（`terraform.state` が設定され、読める場合のみ）
4. テストファイルの上書き値（`ip_sets` など）
5. いずれでも解決できなければ「不明」とし、その値に依存する評価は飛ばして件数を出す

### 6.4 git の ref を読む

`--ref REF` を付けると、`git show REF:<path>` で指定 ref のファイルを読む。チェックアウトや worktree は不要。`diff --base REF --head REF` はこれを 2 回行う。

## 7. 評価エンジン（シミュレータ）

すべてのコマンドは、構成と 1 件のリクエストから判定を返す同じエンジンを使う。

### 7.1 評価順

- Web ACL のルールを Priority 順に並べ、Rule Group の参照を展開して 1 本の列にする。
- Rule Group 内の終端アクション（Allow / Block、Captcha / Challenge の成功時）は Web ACL 全体の評価を終える。
- `OverrideAction: Count` の参照は、中のアクションを Count に置き換える。
- マネージドルールグループと `external_rules` に一致するルールは中身を評価せず、そこに達した時点で「**到達**」として評価を止める。
- どのルールにも一致しなければ Web ACL の既定アクション。

### 7.2 判定結果

| 結果 | 意味 |
|---|---|
| `ALLOW` / `BLOCK` / `CAPTCHA` / `CHALLENGE` | 終端したルールの名前とともに返す |
| `REACHES <ルール>` | 中身を評価しないルールに達した |
| `DEFAULT <アクション>` | 既定アクションに達した |
| `UNKNOWN` | 評価に必要な値が不明、または再現できない文に依存した |

Count ルールが付けたラベルは保持し、`LabelMatch` 文の評価に使う。

### 7.3 変換

各変換（`LOWERCASE`、`URL_DECODE`、`URL_DECODE_UNI`、`NORMALIZE_PATH`、`NORMALIZE_PATH_WIN`、`COMPRESS_WHITE_SPACE`、`REMOVE_NULLS`、`HTML_ENTITY_DECODE`、`JS_DECODE`、`BASE64_DECODE` ほか）を AWS のドキュメントの記述どおりに実装する。パース前の変換（クエリ文字列）にも対応する。各変換には既知の入出力によるテストを持たせる。

### 7.4 文ごとの対応

| 文 | 対応 |
|---|---|
| ByteMatch、RegexMatch、RegexPatternSetReference、SizeConstraint、IPSetReference、GeoMatch、LabelMatch、And / Or / Not | 再現する |
| SqliMatch、XssMatch | 再現しない。テストで結果を上書きしない限り `UNKNOWN` |
| RateBased | 閾値は超えていないものとして扱い、注記を付ける |
| ManagedRuleGroup、外部管理ルール | 中身を評価しない（`REACHES`） |

### 7.5 リクエストの形

```yaml
request:
  method: GET
  path: /app/fonts/..%2f..%2fapi/session/properties   # 生のパス（エンコードされたまま）
  query: a=1&b=2
  headers: { user-agent: Mozilla/5.0 }
  cookies: { session: xxx }
  body: ""                    # 任意
  ip: 203.0.113.10
  country: JP                 # GeoMatch 用（任意）
```

## 8. 公開範囲（`exposure`）

### 8.1 目的

テストを書かなくても、「どの送信元から、どのパスが、どこまで届くか」を一覧で読めるようにする。PR では `diff` でこの一覧の差分を出す。人は「これを外に見せてよいか」だけを判断すればよい。

### 8.2 出力例

```
許可リスト外の IP から、外部管理ルールを通らずに届く
  GET  /app/embed.js
  GET  /app/dist/<英数字 . _ ->
  GET  /app/fonts/<英数字 . _ - />

許可リスト外の IP から届く（外部管理ルールの検査あり）
  （なし）

許可 IP から、外部管理ルールを通らずに届く
  *    /api/dataset[/<英小文字 _>]
  *    /api/health

許可 IP から届く（外部管理ルールの検査あり）
  その他すべて
```

### 8.3 計算方法

1. **送信元の区分**: 構成に現れる IP Set 参照と GeoMatch から、送信元を区分に分ける（例: 「許可リストに含まれる / 含まれない」）。
2. **終端ルールの列挙**: 評価順に沿って、各区分ごとに終端ルール（Allow / Block）と、その手前で除外される条件を集める。
3. **表示**: 終端ルールの条件を、メソッドとパスのパターンとして読める形にする。正規表現は代表的な形（`<英数字 . _ ->` など）に要約する。パス以外の条件（ヘッダ、クエリ）は「条件: …」として添える。
4. **行き先の分類**: 「通らずに届く（Allow で終端）」「外部管理ルールに到達」「遮断」に分ける。

v1 では、手前のルールとの重なりを「ただし ○○ を除く」と注記する方式とし、正規表現の差集合（オートマトン演算）による厳密な計算は §15 の検討事項とする。

## 9. テスト（`test`）

### 9.1 テストファイル `wafgap_test.yml`

```yaml
ip_sets:                       # IP Set の中身をテスト用の値で上書き
  allow-ips-v4: [198.51.100.0/24]
  allow-ips-v6: []
tests:
  - name: 埋め込みスクリプトは許可リスト外からも取得できる
    request: { method: GET, path: /app/embed.js, ip: 203.0.113.10 }
    expect:  { action: ALLOW, rule: allow-embed-paths }
  - name: トラバーサルでセッション API に届かない
    request: { method: GET, path: /app/fonts/..%2f..%2fapi/session/properties, ip: 203.0.113.10 }
    expect:  { action: BLOCK, rule: block-non-allowed-ips }
  - name: 許可 IP からの通常のリクエストは外部管理ルールまで届く
    request: { method: GET, path: /api/user/current, ip: 198.51.100.5 }
    expect:  { reaches: external }
```

`expect` に書けるもの: `action`、`rule`、`reaches`（`external` / `managed` / `default` / ルール名）、`labels`（付与されるラベル）。

テストファイルは最初から書くものではなく、`exposure` のレビューや `--suggest` で採用したケースを残していく場所と位置づける。

### 9.2 変形（`--mutate`）

各テストケース（テストがなければ `exposure` の各パターンから作った代表例）を種にして、変形したリクエストを評価する。

**変形の種類**

| 分類 | 例 | オリジンでの扱い |
|---|---|---|
| RFC 3986 上で等価 | 予約されていない文字のパーセントエンコード（`a` → `%61`） | 常に等価 |
| 大文字小文字 | `/App/Fonts/...` | `origin.case_sensitive` に従う |
| ドットセグメント | `/./`、`/x/../`、`//` | `origin.normalizes_dot_segments` に従う |
| エンコードされた区切り | `%2f`、`%5c` | `origin.decodes_encoded_slash` に従う |
| 二重エンコード | `%252e`、`%252f` | `origin.decodes_percent` に従う |
| パスパラメータ | `;x` | `origin.strips_path_params` に従う |
| 脱出 | 種のパス ＋ `../` × n ＋ 到達先（`protected_paths`、または `exposure` で遮断される側のパス） | 上記の組み合わせ |

**報告する条件**

変形後のリクエストについて、

- WAF の判定（エンジンの結果）と
- 「オリジンが解釈したパス」で同じリクエストを評価した判定

が食い違うものを報告する。例: WAF は許可したが、オリジンが解釈したパス（到達先）は本来遮断される、など。

```
mutate: allow-embed-paths
  種:   GET /app/fonts/lato.woff2 (203.0.113.10) → ALLOW
  変形: GET /api/session/properties/..%2f..%2f..%2fapp/embed.js
    URL_DECODE     → /api/session/properties/../../../app/embed.js
    NORMALIZE_PATH → /app/embed.js
    → WAF: ALLOW (allow-embed-paths)
    オリジン（%2f を区切りとして扱わない）: /api/session/properties/..%2f..%2f..%2fapp/embed.js
    → 本来の判定: BLOCK (block-non-allowed-ips)
  [要確認] WAF とオリジンでパスの解釈が異なります。オリジンの挙動を確認してください。
```

### 9.3 オリジンの解釈

```yaml
origin:
  case_sensitive: true           # パスの大文字小文字を区別する
  decodes_percent: once          # none | once | recursive
  decodes_encoded_slash: false   # %2f を区切りとして扱う
  normalizes_dot_segments: true  # /./ や /../ を畳む
  strips_path_params: true       # ;xxx を取り除く
```

既定値は、WAF と解釈がずれる側（報告が多くなる側）に倒す。

### 9.4 提案（`--suggest`）

構成の形から、確認すべきケースの雛形を出す。人は採否を選ぶだけで、採用したものを `wafgap_test.yml` に追記する（`--write`）。

| 検出する形 | 提案するケース |
|---|---|
| IP 制限より前の Allow | 許可リスト外から、許可パスの隣（親・兄弟）が止まる／許可パス経由のトラバーサルが止まる／GET 以外が止まる |
| パスの前方一致による Allow | 前方一致の境界（`/admin` と `/administrator`） |
| 誤検知回避の Allow（外部管理ルールより前） | 許可 IP 以外からは同じパスが外部管理ルールまで届く |
| Block の正規表現 | 大文字小文字、エンコード、末尾スラッシュの違い |

## 10. ログ再生（`replay`）

### 10.1 目的

テストを書かずに、実際の通信で「判定が変わるリクエスト」を見つける。意図しない許可と、誤検知（意図しない遮断）の両方を対象にする。

### 10.2 入力

- `--logs s3://bucket/prefix`（読み取り権限が必要）、または `--logs ./dir`（`aws s3 cp` 等で取得したもの）
- `--since 7d`、`--limit N`
- AWS WAF のログ形式（JSON Lines、gzip 可）

### 10.3 動作

1. ログの各リクエストを、変更前の構成と変更後の構成の両方で評価する。
2. 判定が変わったものを、（メソッド、パスのパターン、変更前 → 変更後）でまとめて件数とともに出す。
3. ログ中の外部管理ルールによる遮断は、`--seed-tests` で変形の種として取り込める。

```
replay: 直近 7 日、12,480 件中 判定が変わる 3 件
  GET /app/embed.js     203.0.113.x  BLOCK(block-non-allowed-ips) → ALLOW(allow-embed-paths)  ×2
  GET /app/locales/ja   203.0.113.x  BLOCK → BLOCK（変化なし、参考）
```

### 10.4 シミュレータの検証（`--verify`）

`--live` の構成でログを評価し、ログに記録された終端ルール（`terminatingRuleId`）と一致するかを確かめる。一致率と不一致の例を出し、シミュレータの再現度を測る。

### 10.5 取り扱い

ログには IP アドレス、ヘッダ、クエリが含まれる。処理はメモリ上で行い、ファイルに書き出さない。出力では IP アドレスを部分的にマスクし、ヘッダとクエリの値は出さない。

## 11. lint

静的に分かり、誤検知が少ないものに絞る。ルールのアクションが許可系（Allow）か遮断系（Block、Captcha、Challenge）かで重大度を変える。

| 名前 | 内容 | 重大度 |
|---|---|---|
| `transform-missing` | 変換がないことで、遮断系ルールをすり抜ける入力が作れる（作れない場合は出さない） | 遮断系 high |
| `regex-unanchored` | `^` / `$` がなく部分一致になる | 許可系 high |
| `regex-unescaped-dot` | `\.` のつもりの `.` | 許可系 medium |
| `regex-alternation` | `^a\|b$` のような選択の優先順位の誤り | high |
| `path-class-without-normalize` | 文字クラスが `.` と `/` を含み、`NORMALIZE_PATH` なしで `UriPath` を許可 | 許可系 high |
| `allow-terminates-ruleset` | Rule Group 内の Allow が後続（外部管理、マネージド、レートベース）の評価を打ち切る | info（後続にレートベースがあれば medium） |
| `unmanaged-rules` | Web ACL に Terraform 管理外のルールがある。土台の指定を促す | info |
| `rulegroup-replace-conflict` | Rule Group の固定名と `create_before_destroy` の併用（再作成時に名前が衝突する） | low |

抑制は HCL のコメント（`# wafgap:ignore regex-unanchored 理由`）か `wafgap.yml` で行い、理由を必須にする。

## 12. CLI

### 12.1 コマンド

```
wafgap render   [土台] [重ね合わせ]
wafgap exposure [土台] [重ね合わせ]
wafgap diff     [土台] (--base REF --head REF | --base REF | --plan FILE | --state SRC)
wafgap test     [土台] [重ね合わせ] [--file wafgap_test.yml] [--mutate] [--suggest [--write]]
wafgap replay   [土台] [重ね合わせ] --logs SRC [--since D] [--verify] [--seed-tests]
wafgap lint     [土台] [重ね合わせ]
wafgap snapshot --out DIR      # --live の取得結果をファイルに保存（受け渡し用）
wafgap version
```

`diff` の組み合わせ:

| 指定 | 比べるもの | 場面 |
|---|---|---|
| `--base REF --head REF` | 2 つの ref の HCL をそれぞれ土台に重ねたもの | 手元での PR レビュー |
| `--base REF` ＋ `--live` | ref の HCL を重ねたもの と 実態 | ドリフト、手動ルールの残存確認 |
| `--plan FILE` ＋ `--live` | 実態 と 実態に plan を重ねたもの | CI |
| `--state SRC` ＋ `--live` | state を重ねたもの と 実態 | apply 後、定期実行 |

### 12.2 共通オプション

| オプション | 意味 |
|---|---|
| `--config FILE` | 設定ファイル（既定 `./wafgap.yml`） |
| `--profile`、`--region` | AWS の認証設定（`AWS_PROFILE` 等の標準の設定にも従う） |
| `--format text\|markdown\|json\|sarif` | 出力形式（`sarif` は `lint` のみ） |
| `--fail-on LEVEL` | この重大度以上、またはテスト失敗があれば終了コード 1 |
| `--no-redact` | マスクを無効にする |

### 12.3 終了コード

| コード | 意味 |
|---|---|
| 0 | 問題なし |
| 1 | テスト失敗、または `--fail-on` 以上の指摘 |
| 2 | 実行エラー（入力不正、権限不足で必須の土台が取れない等） |

### 12.4 出力

- **text**: 端末で読む形式。
- **markdown**: PR のコメントやレビューにそのまま貼れる形式。`diff` では公開範囲の差分を先頭に置く。
- **json**: 機械処理用。スキーマを版管理する。
- 最後に要約（対象、指摘件数、評価できなかった件数とその理由）を必ず出す。

## 13. 使い方

### 13.1 手元での PR レビュー（CI に手を入れない）

```sh
git fetch origin pull/123/head:pr-123
cd path/to/terraform/dir

wafgap diff --base origin/main --head pr-123 --live --profile readonly --format markdown
wafgap test --hcl --ref pr-123 --live --mutate --suggest
```

### 13.2 手元にある権限ごとのモード

| 手元にあるもの | できること | できないこと |
|---|---|---|
| リポジトリだけ | Rule Group 単体の公開範囲・変形・lint、ref 間の差分 | Web ACL 全体の順序 |
| ＋スナップショット | Web ACL 全体の順序込みの評価 | IP Set の中身（テストの `ip_sets` で与える） |
| ＋WAF の読み取り権限 | `--live` での評価 | なし（IP Set の中身は読むが出力しない） |
| ＋state の読み取り権限 | 限定版 HCL で解決できない参照を補う | なし |
| ＋WAF ログの読み取り権限 | `replay` | なし |
| ＋plan が取れる | `--plan` による正確な重ね合わせ | なし |

### 13.3 CI（tfaction の例）

plan ジョブの `Plan` ステップの直後に追加する。この時点で plan の結果と plan 用ロールの認証情報が揃っている。

```yaml
      - name: wafgap
        if: hashFiles(format('{0}/wafgap.yml', env.TFACTION_WORKING_DIR)) != ''
        working-directory: ${{ env.TFACTION_WORKING_DIR }}
        run: |
          terraform show -json tfplan.binary > tfplan.json   # plan JSON が無い場合
          wafgap diff --live --plan tfplan.json --format markdown > wafgap.md
          wafgap test --live --plan tfplan.json --mutate --fail-on high
```

結果の PR コメントは github-comment 等で行う。plan ファイル名と `TFACTION_WORKING_DIR` の参照可否は tfaction のバージョンで確認する。

### 13.4 apply 後・定期実行

```sh
wafgap diff --state s3://example-tfstate/... --live
```

手動で置いたルールの残存や、外部サービスによる順序の変化を検出する。

## 14. 非機能要件

### 14.1 実装と配布

- 言語: Go。単一バイナリ。
- 主な依存: `aws-sdk-go-v2`、`hashicorp/hcl/v2`、`hashicorp/terraform-json`、`fujiwara/tfstate-lookup`。git の読み取りには `git` コマンドを使う。
- 配布: GitHub Releases、aqua registry、Homebrew。
- 土台が `--live` のとき以外はネットワークに接続しない。

### 14.2 権限

同梱する最小限の IAM ポリシー（読み取りのみ）:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "wafv2:ListWebACLs", "wafv2:GetWebACL", "wafv2:GetRuleGroup",
      "wafv2:GetRegexPatternSet", "wafv2:GetIPSet",
      "wafv2:DescribeManagedRuleGroup", "wafv2:GetLoggingConfiguration"
    ],
    "Resource": "*"
  }]
}
```

`replay` で S3 から直接読む場合は、ログのバケットへの `s3:GetObject` と `s3:ListBucket` を追加する。

### 14.3 機密情報

- 出力では既定で、アカウント ID、IP アドレス（後半をマスク）、ARN（リソース名だけ残す）をマスクする。
- state と plan は WAF 関連のリソース以外を読み捨てる。
- ログは §10.5 のとおり。
- ツール本体、テストフィクスチャ、ドキュメントに特定の顧客の名前、ホスト名、ルールの固有値を含めない。実案件のルールをフィクスチャにする場合は匿名化する。

### 14.4 性能

- 100 ルール規模の Web ACL で、`test --mutate` が 10 秒以内。
- `replay` は 10 万件を 1 分以内。

## 15. 実装計画

| 段階 | 内容 | 完了条件 |
|---|---|---|
| M1 | 評価エンジン（変換と主要な文）、`--snapshot` / `--live`、`render` | スナップショットから評価順を出し、1 件のリクエストの判定を返せる |
| M2 | 限定版 HCL、`--ref`、`exposure`、`diff --base --head` | 手元で 2 つの ref の公開範囲の差分が出る |
| M3 | `test`、`--mutate` | テストファイルと変形で、解釈のずれが報告される |
| M4 | `replay`、`--verify` | ログで判定が変わるリクエストと、シミュレータの一致率が出る |
| M5 | `--plan` / `--state`、markdown 出力、CI の例 | tfaction の CI で PR にコメントできる |
| M6 | `lint`、`--suggest` | 提案の採用でテストファイルが更新される |

## 16. 未決事項

- **変換の実挙動**: `NORMALIZE_PATH` や `URL_DECODE` の不正なシーケンスに対する挙動など、ドキュメントで決まらない部分の検証方法（検証用 Web ACL を用意するか、`replay --verify` で補正するか）。
- **正規表現エンジンの差**: AWS WAF の正規表現と Go の `regexp`（RE2）の差の洗い出し。
- **公開範囲の厳密化**: 正規表現の差集合による計算を入れるか、注記方式のままにするか。
- **SQLi / XSS 文**: `UNKNOWN` のままにするか、近似の検知を入れるか。
- **複数 Web ACL**: 1 つの設定ファイルで複数の Web ACL を扱うか。
- **限定版 HCL の範囲**: `for_each` や `dynamic` の単純なケースまで評価するか。
- **公開範囲**: 社内ツールか OSS か。名前の重複確認。
