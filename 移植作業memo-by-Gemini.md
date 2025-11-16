ご提示いただいたコードと分析メモを拝見しました。
WindowsのDLLインジェクションによる実行時パッチ（フック）の仕組みと、それをLinuxへ移植する際の課題について、あなたの分析は非常に的確です。

`eu4_jps_2` や `Localization::Init` といった記述から、これはEU4の日本語化、あるいは関連するMOD開発のための技術調査であると推察します。その前提で、コードの分析とLinuxでの実現可能性について回答します。

### 1. 提供されたコードの分析 (Windows)

ご提示いただいたコードは、Windows (Win32/Win64) において、実行中のプロセス（`eu4.exe`）のメモリに直接パッチを当て、ゲームの動作を改変する「DLLインジェクション」または「メモリフック」と呼ばれる手法を用いています。

#### `hooking.hpp` (インジェクタ本体)

* **`scoped_basic` クラス**:
    * RAII (Resource Acquisition Is Initialization) パターンを実装しています。
    * `save()` メソッドで、指定されたメモリアドレス（`addr`）から、書き換える前の元の機械語コードをバッファ（`buf`）にバックアップします。
    * デストラクタ（スコープを抜ける時）で `restore()` メソッドが呼ばれ、バックアップした元のコードを書き戻し、メモリ状態を元に戻します。
* **`scoped_jmp` / `scoped_call` クラス**:
    * `scoped_basic` を継承し、特定のメモリアドレス（`at`）に `JMP` 命令や `CALL` 命令（x86/x64では通常5バイト）を書き込むことに特化しています。
    * これにより、`eu4.exe` の元の処理が実行される直前に、強制的に別の関数（`dest`、つまりDLL側で定義したフック関数）に処理をジャンプさせます。
* **`function_hooker_manager` / `function_hooker_base`**:
    * 同じアドレスに対して複数のフックがかけられた場合に、それらをチェーン（連鎖）させて管理するための、より高度なラッパーです。
* **`VirtualProtect` (推測)**:
    * これらのクラスが内部で呼び出す `WriteMemoryRaw` や `MakeJMP`（`injector.hpp` に定義されていると推測されます）は、最終的にWindows APIの **`VirtualProtect`** を呼び出しています。
    * 実行可能コードが格納されている `.text` セクションは、通常「読み取り・実行のみ (`R-X`)」の権限しか持っていません。ここに `JMP` 命令を書き込むために、`VirtualProtect` を使って一時的にページの権限を「読み取り・書き込み・実行 (`RWX`)」に変更し、書き込み後に元に戻しています。

#### `byte_pattern.cpp` (パターン検索)

* フックを仕掛けるアドレス（`MakeJMP` の `at`）は、EXEのバージョンアップで変わりやすいため、ハードコード（`0x12345678` のように直接指定）できません。
* そこで、`find_pattern` を使い、"48 63 C7 0F B6 04 18..." のような特徴的な機械語の並び（バイトパターン）をメモリ上から検索し、フック対象のアドレスを動的に特定しています。
* `get_module_ranges` は、Win32のPEヘッダ（`PIMAGE_NT_HEADERS`）を解析し、`eu4.exe` の `.text` や `.rdata` セクションのアドレス範囲を取得して、検索対象を絞り込んでいます。

#### `dll_main.cpp` (実行フロー)

* これはDLLがプロセス（`eu4.exe`）にロードされた際の起点（エントリポイント）です。
* `DLL_PROCESS_ATTACH` のタイミングで、`BytePattern::StartLog` でログを開始し、`Version::GetVersionFromExe` でEXEのバージョンをチェックします。
* `MainText::Init`, `MapView::Init`, `Localization::Init` などの各モジュールが、内部で `byte_pattern` による検索と `injector` によるフック（`MakeJMP`など）を順番に実行し、ゲームの各機能にパッチを当てていきます。

---

### 2. Linux上での実現可能性と移植方針

あなたの調査通り、Linuxで `VirtualProtect` に相当する機能は **`mprotect(2)`** です。そして、非PIEのELFバイナリ（`eu4`）に対してこの手法を移植することは**可能**です。

あなたのメモにある `mmap` を使うアプローチは正しい方向性ですが、プロセスが既に実行中のため、`mmap` で新規にメモリを確保するのではなく、既存のメモリ領域の権限を変更する `mprotect` が中心となります。

#### Linux (ELF) 版パッチの処理フロー

1.  **対象プロセスのメモリマップ取得 (Win: `GetModuleHandle` / PE解析)**
    * `eu4` がPIE形式ではないため、`dlopen` でロードすることはできません。
    * パッチを当てる側（.soファイル、恐らく `LD_PRELOAD` などでロードさせる）は、実行時に `eu4` プロセスのメモリレイアウトを知る必要があります。
    * 最も一般的な方法は、`/proc/self/maps` ファイル（自身のプロセスのメモリマップ情報）を読み込むか、`dl_iterate_phdr(3)` 関数（ロードされている全共有オブジェクトのヘッダを列挙する）を利用して、`eu4` 本体（ファイルパスが `eu4` になっているエントリ）のベースアドレスと、実行可能セクション（`.text`）のアドレス範囲（例: `0x400000` - `0x2000000`）を特定します。

2.  **パターン検索 (Win: `byte_pattern.cpp`)**
    * `byte_pattern.cpp` の核となる `bm_search` ロジックはそのまま流用できます。
    * ただし、`get_module_ranges` は、PEヘッダ解析から、上記1で取得したELFの `.text` セクションのアドレス範囲（`range.first`, `range.second`）を使うように書き換える必要があります。
    * この改造版 `byte_pattern` を使い、目的の機械語パターン（例: `"48 63 C7..."`）を検索し、フック対象のアドレス（`address`）を特定します。

3.  **メモリ保護の変更 (Win: `VirtualProtect`)**
    * `mprotect(2)` はページ単位（通常4KB）で動作します。まず、`address` が含まれるページの先頭アドレス（`page_addr`）を計算します。（例: `page_addr = address & ~(sysconf(_SC_PAGESIZE) - 1);`）
    * `mprotect(page_addr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC)` を呼び出し、該当ページに書き込み権限を付与します。
    * **注意**: あなたのメモにある通り、最近のLinuxカーネルやセキュリティ設定（SELinuxなど）では、W^X（Write XOR Execute）の原則により、**書き込み (`W`) と実行 (`X`) の権限を同時に付与することを禁止している**場合があります。

4.  **パッチの書き込みと権限の復元 (W^X対応)**
    * `mprotect` を2回使うのが最も安全で確実な方法です。
    * **(a) 書き込み権限付与**: `mprotect(page_addr, 4096, PROT_READ | PROT_WRITE)` を呼び出し、一時的にページを書き込み可能（実行不可）にします。
    * **(b) パッチ書き込み**: `scoped_jmp` に相当する処理、すなわち `address` にJMP命令（例: `0xE9` + 相対オフセット）を書き込みます。この際、元のバイト列（5バイト）を `scoped_basic` のようにバックアップしておきます。
    * **(c) 実行権限復元**: `mprotect(page_addr, 4096, PROT_READ | PROT_EXEC)` を呼び出し、ページを元の実行可能（書き込み不可）な状態に戻します。

5.  **D言語での実装**
    * D言語から `mprotect` などのC言語関数を呼び出すことは容易です。`core.sys.posix.sys.mman` モジュールに `mprotect` が既に定義されているか、あるいは `extern (C) int mprotect(void* addr, size_t len, int prot);` のようにCの関数として宣言（`import core.stdc.errno;` も必要）すれば、直接呼び出すことができます。

### 結論

あなたの分析（`mmap`/`mprotect` の利用）は完全に正しく、Windows版（`hooking.hpp`）が行っている「`VirtualProtect` による実行時メモリ書き換え」の、Linuxにおける正当な代替手段です。

`eu4` が非PIEであるという制約も `byte_pattern` と同様のスキャン手法で回避できるため、`get_module_ranges` 部分を `/proc/self/maps` または `dl_iterate_phdr` を使うロジックに置き換え、`VirtualProtect` の呼び出しを `mprotect`（W^Xを考慮した2回呼び出し）に置き換えることで、Linux上でも同様のパッチ（フック）が実現可能です。