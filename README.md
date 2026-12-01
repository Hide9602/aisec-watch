# AISEC 外部攻撃面モニタリング（アプリ版）

顧客側の設定を一切もらわずに、外から観測できる範囲だけで「露出」を毎日測るダッシュボード。
Genspark に依存しません。

- `scan.py` … 1ドメインをスキャンして `data.json` を書き換える（標準ライブラリのみ）
- `index.html` … `data.json` を読んで描く画面（ビルド不要・1ファイル）
- `.github/workflows/scan.yml` … 毎日 06:00 JST にスキャンして `data.json` をコミット（GitHub Pages が自動で再配信）

## 顧客を増やすとき
`scan.py` の引数（ドメイン）を変えて、顧客ごとにフォルダを持たせる想定。顧客に求める作業は「ドメインを伝える」だけ。

## 見えるもの／見えないもの
見える: HTTPS/TLS・セキュリティヘッダ・メール認証（SPF/DMARC/MX）・CAA・露出ファイル・robots/sitemap・公開ページの応答
見えない: 攻撃元の国・遮断数（顧客側のCloudflareログが必要）

発行: ZETA SOLUTIONS株式会社 / AISEC / info@zetasol.jp
