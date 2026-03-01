<?php
/**
 * WebRecon Suite v4.0 — History scan & background mode
 * Fix: HOME=/var/www (www-data) → semua Go tools gagal buat config
 *      Solusi: RECON_HOME = OUTPUT_DIR/.recon_home (selalu writable)
 *              XDG_CONFIG_HOME + XDG_CACHE_HOME di-override
 *              subfinder: hapus -cd flag (tidak didukung)
 *              nuclei -config flag eksplisit
 *              nuclei provider.yaml corrupt → auto-delete
 */

define('APP_VER',    '4.0'); // scan history, background mode (v4.0)
define('OUTPUT_DIR', __DIR__ . '/recon_output');
define('MAX_TIME',   270);  // detik per tool

// ── RECON_HOME: direktori HOME buatan khusus yang selalu writable ──────
// www-data HOME=/var/www (tidak writable) → semua tools Go gagal buat config
// Solusi: paksa HOME ke folder di dalam OUTPUT_DIR yang sudah kita buat
define('RECON_HOME', OUTPUT_DIR . '/.recon_home');

// ── ENV PATH (semua lokasi binary Go + Python) ──────────────────────
$_real_home = getenv('HOME') ?: (function_exists('posix_getpwuid') ? (posix_getpwuid(posix_getuid())['dir'] ?? '/root') : '/root');
$ENV_PATH = implode(':', array_unique([
    '/usr/local/go/bin', '/usr/local/sbin', '/usr/local/bin',
    '/usr/sbin', '/usr/bin', '/sbin', '/bin',
    '/root/go/bin',      '/root/.local/bin',
    $_real_home . '/go/bin',
    $_real_home . '/.local/bin',
    getenv('PATH') ?: '',
]));

// ── Cari binary (multi-path) ─────────────────────────────────────────
function find_bin(string $name): string {
    global $ENV_PATH;
    foreach (explode(':', $ENV_PATH) as $d) {
        $f = rtrim($d, '/') . '/' . $name;
        if ($f && is_executable($f)) return $f;
    }
    $w = trim((string)shell_exec("which " . escapeshellarg($name) . " 2>/dev/null"));
    return $w;
}

// ── Temukan paramspider (binary ATAU python module) ───────────────────
function find_paramspider(): array {
    global $ENV_PATH;
    // Gunakan real HOME (bukan RECON_HOME) untuk cari pip --user install
    $_rh = getenv('HOME') ?: '/root';

    // Semua kemungkinan path binary
    $candidates = [
        // system-wide (sudo pip3 install / sudo pip install)
        '/usr/local/bin/paramspider',
        '/usr/bin/paramspider',
        // pip install --user sebagai root
        '/root/.local/bin/paramspider',
        // pip install --user sebagai user lain
        $_rh . '/.local/bin/paramspider',
        // pip install di virtualenv umum
        '/opt/paramspider/bin/paramspider',
        '/opt/venv/bin/paramspider',
    ];

    // 1. Cek semua path kandidat
    foreach ($candidates as $p) {
        if ($p && is_executable($p)) return ['type'=>'bin', 'cmd'=>$p];
    }

    // 2. which / PATH lookup
    $bin = find_bin('paramspider');
    if ($bin) return ['type'=>'bin', 'cmd'=>$bin];

    // 3. Python module import (pip3 install paramspider)
    $py = trim((string)shell_exec("python3 -c 'import paramspider; print(\"OK\")' 2>/dev/null"));
    if ($py === 'OK') {
        // Juga coba dapatkan path entry_point-nya
        $ep = trim((string)shell_exec("python3 -c \"
import sys, os
try:
    from importlib.metadata import distribution
    d = distribution('paramspider')
    for f in d.files or []:
        s = str(f)
        if 'paramspider' in s and not s.endswith('.py') and not '__pycache__' in s:
            full = os.path.join(sys.prefix, s)
            if os.path.isfile(full):
                print(full)
                break
except: pass
\" 2>/dev/null"));
        if ($ep && is_executable($ep)) return ['type'=>'bin', 'cmd'=>$ep];
        return ['type'=>'module', 'cmd'=>'python3 -m paramspider'];
    }

    // 4. pip show untuk temukan lokasi
    $pip_show = trim((string)shell_exec("pip3 show paramspider 2>/dev/null | grep -i location"));
    if ($pip_show) {
        // Location: /usr/local/lib/python3.x/dist-packages
        if (preg_match('/Location:\s*(.+)/', $pip_show, $m)) {
            $loc = trim($m[1]);
            // Coba common entry points
            foreach (['../../../bin/paramspider', '../../bin/paramspider', '../bin/paramspider'] as $rel) {
                $abs = realpath($loc . '/' . $rel);
                if ($abs && is_executable($abs)) return ['type'=>'bin', 'cmd'=>$abs];
            }
        }
    }

    return ['type'=>'none', 'cmd'=>''];
}

// ── Siapkan RECON_HOME: buat semua direktori config yang dibutuhkan tools ──
function prepare_recon_home(): void {
    // Direktori config untuk setiap Go tool
    $dirs = [
        RECON_HOME,
        RECON_HOME . '/.config/subfinder',
        RECON_HOME . '/.config/nuclei',
        RECON_HOME . '/.config/katana',
        RECON_HOME . '/.config/urlfinder',
        RECON_HOME . '/.config/hakrawler',
        RECON_HOME . '/.config/gau',
        RECON_HOME . '/.cache',           // nuclei/katana cache dir
        RECON_HOME . '/.cache/nuclei',    // nuclei cache
        RECON_HOME . '/.pdtm',
        RECON_HOME . '/nuclei-templates', // fallback template dir
    ];
    foreach ($dirs as $d) {
        if (!is_dir($d)) @mkdir($d, 0755, true);
    }

    // ── subfinder config minimal ──────────────────────────────────────
    $sf = RECON_HOME . '/.config/subfinder/config.yaml';
    if (!file_exists($sf)) {
        file_put_contents($sf,
            "# subfinder config - auto generated by WebRecon Suite\n" .
            "resolvers:\n" .
            "  - 1.1.1.1\n" .
            "  - 8.8.8.8\n" .
            "sources: []\n" .
            "all-sources: false\n"
        );
    }

    // ── nuclei config minimal ─────────────────────────────────────────
    $nc = RECON_HOME . '/.config/nuclei/config.yaml';
    if (!file_exists($nc)) {
        // nuclei config harus kosong, jangan ada key yang tidak valid
        file_put_contents($nc, "# nuclei config - auto generated by WebRecon Suite\n");
    }

    // ── Hapus/buat provider.yaml yang valid ─────────────────────────
    $prov = RECON_HOME . '/.config/nuclei/provider.yaml';
    if (file_exists($prov)) {
        $c = trim((string)file_get_contents($prov));
        // Hapus jika corrupt (bukan format YAML yang valid)
        if (!str_starts_with($c, 'id:') && !empty($c)) {
            @unlink($prov);
        }
    }
    // Buat provider.yaml minimal yang valid jika tidak ada
    if (!file_exists($prov)) {
        file_put_contents($prov, "# nuclei cloud provider config\nid: \"\"\n");
    }

    // ── katana config minimal ─────────────────────────────────────────
    $kc = RECON_HOME . '/.config/katana/config.yaml';
    if (!file_exists($kc)) {
        file_put_contents($kc, "# katana config\n");
    }

    // ── gau config minimal ────────────────────────────────────────────
    $gc = RECON_HOME . '/.config/gau/config.toml';
    if (!file_exists($gc)) {
        @mkdir(RECON_HOME . '/.config/gau', 0755, true);
        file_put_contents($gc,
            "[filters]\n" .
            "blacklist = [\"png\",\"jpg\",\"gif\",\"svg\",\"css\",\"woff\",\"ttf\",\"ico\"]\n"
        );
    }
}

// ── Fix nuclei config legacy (fallback) ──────────────────────────────
function fix_nuclei_config(): void {
    prepare_recon_home(); // delegasi ke fungsi utama
}

// ── Build command per tool ───────────────────────────────────────────
// ── Pesan instalasi per tool ─────────────────────────────────────────
function install_hint(string $tool): string {
    $hints = [
        'subfinder'   => "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        'gau'         => "go install github.com/lc/gau/v2/cmd/gau@latest",
        'waybackurls' => "go install github.com/tomnomnom/waybackurls@latest",
        'hakrawler'   => "go install github.com/hakluke/hakrawler@latest",
        'katana'      => "go install github.com/projectdiscovery/katana/cmd/katana@latest",
        'urlfinder'   => "go install github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest",
        'nuclei'      => "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        'paramspider' => "sudo pip3 install paramspider",
    ];
    return $hints[$tool] ?? 'tidak diketahui';
}

// ── Cek binary, return path atau kosong ───────────────────────────────
function req_bin(string $name): string {
    $p = find_bin($name);
    return $p; // kosong = tidak ada
}

function build_command(string $tool, string $domain, string $outfile): string {
    $https = 'https://' . $domain;
    $dom   = escapeshellarg($domain);
    $url   = escapeshellarg($https);
    $out   = escapeshellarg($outfile);

    // Semua tool binary: cek dulu, kalau tidak ada → return NOT_FOUND dengan hint
    $need_bin = function(string $name) use ($tool): string {
        $p = req_bin($name);
        if ($p === '') {
            // throw-like: kembalikan marker khusus
            return "__NOTFOUND__:{$name}:" . install_hint($tool);
        }
        return $p;
    };

    switch ($tool) {
        case 'subfinder': {
            $b = $need_bin('subfinder');
            if (str_starts_with($b, '__NOTFOUND__')) return $b;
            // CATATAN: subfinder TIDAK punya flag -cd
            // Config dir otomatis dibaca dari $HOME/.config/subfinder/
            // HOME sudah di-set ke RECON_HOME di environment proc_open
            // Jadi tidak perlu flag apapun, cukup set HOME
            return "$b -d $dom -silent -all 2>&1 | tee $out";
        }

        case 'gau': {
            $b = $need_bin('gau');
            if (str_starts_with($b, '__NOTFOUND__')) return $b;
            return "echo $dom | $b --blacklist png,jpg,gif,svg,css,woff,ttf,ico --threads 5 --timeout 15 2>&1 | tee $out";
        }

        case 'waybackurls': {
            $b = $need_bin('waybackurls');
            if (str_starts_with($b, '__NOTFOUND__')) return $b;
            return "echo $dom | $b 2>&1 | tee $out";
        }

        case 'hakrawler': {
            $b = $need_bin('hakrawler');
            if (str_starts_with($b, '__NOTFOUND__')) return $b;
            // FIXED: hakrawler uses -d (not -depth), no -plain flag, add -u for unique
            return "echo $url | $b -d 3 -insecure -u -t 8 2>&1 | tee $out";
        }

        case 'katana': {
            $b = $need_bin('katana');
            if (str_starts_with($b, '__NOTFOUND__')) return $b;
            // FIXED: katana uses -d (not -depth), removed -retry (not a valid flag)
            return "$b -u $url -d 3 -silent -no-color -timeout 10 2>&1 | tee $out";
        }

        case 'urlfinder': {
            $b = $need_bin('urlfinder');
            if (str_starts_with($b, '__NOTFOUND__')) return $b;
            // FIXED: removed -all (not valid), using correct flags
            return "$b -d $dom -silent 2>&1 | tee $out";
        }

        case 'paramspider': {
            $ps = find_paramspider();
            if ($ps['type'] === 'none') {
                return "__NOTFOUND__:paramspider:" . install_hint('paramspider');
            }
            if ($ps['type'] === 'module') {
                return "python3 -m paramspider -d $dom 2>&1 | tee $out";
            }
            return "{$ps['cmd']} -d $dom 2>&1 | tee $out";
        }

        case 'nuclei': {
            prepare_recon_home();
            $b = $need_bin('nuclei');
            if (str_starts_with($b, '__NOTFOUND__')) return $b;

            // ── Cari nuclei-templates di 7 lokasi (prioritas: /opt → world-readable) ──
            // MASALAH: www-data tidak bisa tulis ke /root/.config & /root/.cache
            // SOLUSI:
            //   1. Templates di-scan dari lokasi world-readable (/opt, /usr/share)
            //   2. Config & cache ditulis ke RECON_HOME (via XDG env yg di-set di proc_open)
            //   3. TIDAK ada auto-download (www-data tidak punya izin tulis ke /root)
            global $_real_home;
            $tpl_search = [
                '/opt/nuclei-templates',            // world-readable, direkomendasikan
                '/usr/share/nuclei-templates',      // system-wide install
                '/root/nuclei-templates',           // jika PHP running sebagai root
                $_real_home . '/nuclei-templates',  // real user home
                RECON_HOME . '/nuclei-templates',   // writable fallback
                '/home/nuclei-templates',
                '/var/www/nuclei-templates',
            ];
            $tpl_dir = '';
            foreach ($tpl_search as $td) {
                if (is_dir($td) && is_readable($td)) {
                    $entries = @scandir($td);
                    if ($entries && count($entries) > 10) {
                        $tpl_dir = $td;
                        break;
                    }
                }
            }

            // ── Templates tidak ditemukan → return error jelas ────────
            if (!$tpl_dir) {
                return "__NOTFOUND__:nuclei-templates:" .
                    "Nuclei templates belum diinstall. Jalankan sebagai ROOT:
" .
                    "  nuclei -update-templates
" .
                    "  mkdir -p /opt/nuclei-templates
" .
                    "  cp -r ~/nuclei-templates/* /opt/nuclei-templates/
" .
                    "  chmod -R 755 /opt/nuclei-templates";
            }

            // ── Build command ──────────────────────────────────────────
            // XDG_CONFIG_HOME & XDG_CACHE_HOME sudah di-set ke RECON_HOME di proc_open env
            // sehingga nuclei akan tulis config/cache ke RECON_HOME (writable by www-data)
            // -t <tpl_dir>  → paksa baca templates dari lokasi yg sudah kita tentukan
            // 2>/dev/null   → buang stderr (version check, permission warnings, dsb)
            // JANGAN pakai grep pipe → bisa mem-filter findings
            $tpl_esc = escapeshellarg($tpl_dir);
            return "$b -u $url "
                 . "-severity low,medium,high,critical "
                 . "-silent -no-color -duc "
                 . "-t $tpl_esc "
                 . "2>/dev/null "
                 . "| tee $out";
        }

        default:
            return '__UNKNOWN__';
    }
}

// ── Sanitize domain ───────────────────────────────────────────────────
function sanitize_domain(string $s): string {
    $s = trim($s);
    $s = preg_replace('#^https?://#i', '', $s);
    $s = explode('/', $s)[0];
    $s = explode(':', $s)[0];
    $s = preg_replace('/[^a-zA-Z0-9.\-]/', '', $s);
    return strtolower($s);
}

function valid_domain(string $d): bool {
    return (bool) preg_match('/^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i', $d);
}

function ensure_dir(): bool {
    if (!is_dir(OUTPUT_DIR)) @mkdir(OUTPUT_DIR, 0755, true);
    if (!is_dir(RECON_HOME)) prepare_recon_home();
    return is_dir(OUTPUT_DIR) && is_writable(OUTPUT_DIR);
}

// ════════════════════════════════════════════════════════════════
//  ROUTE: SSE STREAM
// ════════════════════════════════════════════════════════════════
if (($_GET['action'] ?? '') === 'stream') {

    // Flush semua buffer
    ob_implicit_flush(true);
    while (ob_get_level() > 0) { @ob_end_flush(); }

    header('Content-Type: text/event-stream; charset=utf-8');
    header('Cache-Control: no-cache, no-store, must-revalidate');
    header('X-Accel-Buffering: no');
    header('Connection: keep-alive');

    function ev(array $d): void {
        echo 'data: ' . json_encode($d, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n\n";
        @ob_flush(); @flush();
    }

    $domain  = sanitize_domain($_GET['domain'] ?? '');
    $tool    = preg_replace('/[^a-z_]/', '', $_GET['tool'] ?? '');
    $sid     = preg_replace('/[^a-zA-Z0-9_\-]/', '', $_GET['sid'] ?? '');

    if (!$domain || !$tool || !$sid) {
        ev(['t'=>'error','msg'=>'Parameter tidak lengkap']); exit;
    }
    if (!valid_domain($domain)) {
        ev(['t'=>'error','msg'=>"Domain tidak valid: '$domain'"]); exit;
    }
    if (!ensure_dir()) {
        ev(['t'=>'error','msg'=>'Output dir tidak bisa ditulis: ' . OUTPUT_DIR]); exit;
    }

    // Cek disable_functions
    $disabled = array_map('trim', explode(',', ini_get('disable_functions') ?? ''));
    foreach (['proc_open','exec'] as $fn) {
        if (in_array($fn, $disabled)) {
            ev(['t'=>'error','msg'=>"PHP disable_functions memblokir '$fn'. Edit php.ini!"]); exit;
        }
    }

    $outfile = OUTPUT_DIR . "/{$sid}_{$tool}.txt";
    $cmd     = build_command($tool, $domain, $outfile);

    // Tangani __NOTFOUND__:binaryName:installHint
    if (str_starts_with($cmd, '__NOTFOUND__')) {
        $parts   = explode(':', $cmd, 3);
        $binname = $parts[1] ?? $tool;
        $hint    = $parts[2] ?? '';
        if ($binname === 'nuclei-templates') {
            // Error khusus: nuclei binary ada tapi templates tidak ada
            ev(['t'=>'error', 'msg' =>
                "\u2622\ufe0f Nuclei Templates Tidak Ditemukan!\n\n" .
                "www-data tidak bisa download templates sendiri.\n" .
                "Jalankan perintah ini sebagai ROOT di terminal server:\n\n" .
                "  # Step 1: Download templates sebagai root\n" .
                "  nuclei -update-templates\n\n" .
                "  # Step 2: Copy ke lokasi world-readable\n" .
                "  mkdir -p /opt/nuclei-templates\n" .
                "  cp -r ~/nuclei-templates/* /opt/nuclei-templates/\n" .
                "  chmod -R 755 /opt/nuclei-templates\n\n" .
                "Script otomatis mendeteksi /opt/nuclei-templates saat scan berikutnya."
            ]);
        } else {
            ev(['t'=>'error', 'msg' =>
                "\u274c '{$binname}' tidak ditemukan di PATH.\n" .
                "\n── CARA INSTALL ───────────────────────────────────\n" .
                "{$hint}\n" .
                "\n── LALU ─────────────────────────────────────────\n" .
                "sudo cp ~/go/bin/{$binname} /usr/local/bin/\n" .
                "(agar www-data bisa menemukannya)"
            ]);
        }
        exit;
    }
    if ($cmd === '__UNKNOWN__') {
        ev(['t'=>'error','msg'=>"Tool tidak dikenal: $tool"]); exit;
    }

    // Inject PATH + environment
    // Override HOME → RECON_HOME agar www-data bisa tulis config tools
    $full_cmd = "export PATH=\"{$GLOBALS['ENV_PATH']}\"; export HOME=\"" . RECON_HOME . "\"; " . $cmd;

    ev(['t'=>'start', 'tool'=>$tool, 'domain'=>$domain, 'cmd'=>$cmd]);

    set_time_limit(MAX_TIME + 30);

    $desc = [0=>['pipe','r'], 1=>['pipe','w'], 2=>['pipe','w']];
    $env  = array_merge($_ENV, [
        'PATH'  => $GLOBALS['ENV_PATH'],
        'HOME'  => RECON_HOME,   // <-- kunci fix: arahkan HOME ke direktori writable
        'TERM'  => 'dumb',
        'LANG'  => 'en_US.UTF-8',
        'XDG_CONFIG_HOME' => RECON_HOME . '/.config',  // override XDG config path
        'XDG_CACHE_HOME'  => RECON_HOME . '/.cache',   // override XDG cache path
    ]);

    $proc = proc_open("bash -c " . escapeshellarg($full_cmd), $desc, $pipes, null, $env);

    if (!is_resource($proc)) {
        ev(['t'=>'error','msg'=>'proc_open gagal. Cek permission & disable_functions']); exit;
    }

    fclose($pipes[0]);
    stream_set_blocking($pipes[1], false);
    stream_set_blocking($pipes[2], false);

    $buf_o = $buf_e = '';
    $count = 0;
    $t0    = time();
    $last_tick = 0;

    while (true) {
        $status = proc_get_status($proc);

        // stdout
        $chunk = fread($pipes[1], 8192);
        if ($chunk !== false && $chunk !== '') {
            $buf_o .= $chunk;
            while (($p = strpos($buf_o, "\n")) !== false) {
                $line  = rtrim(substr($buf_o, 0, $p));
                $buf_o = substr($buf_o, $p + 1);
                if ($line !== '') {
                    $count++;
                    // Strip ANSI escape codes
                    $line = preg_replace('/\x1b\[[0-9;]*[mGKHF]/u', '', $line);
                    ev(['t'=>'out','l'=>$line,'n'=>$count,'s'=>time()-$t0]);
                }
            }
        }

        // stderr
        $chunk_e = fread($pipes[2], 4096);
        if ($chunk_e !== false && $chunk_e !== '') {
            $buf_e .= $chunk_e;
            while (($p = strpos($buf_e, "\n")) !== false) {
                $line  = rtrim(substr($buf_e, 0, $p));
                $buf_e = substr($buf_e, $p + 1);
                $line  = preg_replace('/\x1b\[[0-9;]*[mGKHF]/u', '', $line);
                if ($line !== '') {
                    // Pisahkan: nuclei provider warning bukan error fatal
                    $is_warn = (
                        stripos($line, 'provider') !== false ||
                        stripos($line, 'uncove')   !== false ||
                        stripos($line, 'update')   !== false ||
                        stripos($line, 'template') !== false
                    );
                    ev(['t' => $is_warn ? 'warn' : 'err', 'l' => $line]);
                }
            }
        }

        // Tick setiap 1 detik → kirim heartbeat + stats
        $now = time();
        if ($now - $last_tick >= 1) {
            $last_tick = $now;
            $elapsed   = $now - $t0;
            $rate      = $elapsed > 0 ? round($count / $elapsed, 1) : 0;
            ev(['t'=>'tick','n'=>$count,'s'=>$elapsed,'r'=>$rate]);
        }

        if (!$status['running']) break;

        if ((time() - $t0) > MAX_TIME) {
            proc_terminate($proc, 15);
            ev(['t'=>'warn','l'=>'Timeout ' . MAX_TIME . 's — proses dihentikan.']);
            break;
        }

        usleep(60000); // 60ms
    }

    // Flush sisa buffer
    if (($l = trim($buf_o)) !== '') { ev(['t'=>'out','l'=>$l,'n'=>++$count,'s'=>time()-$t0]); }
    if (($l = trim($buf_e)) !== '') { ev(['t'=>'warn','l'=>$l]); }

    fclose($pipes[1]);
    fclose($pipes[2]);
    $exit = proc_close($proc);

    ev([
        't'    => 'done',
        'tool' => $tool,
        'code' => $exit,
        'n'    => $count,
        'file' => basename($outfile),
        'secs' => time() - $t0,
    ]);
    exit;
}

// ════════════════════════════════════════════════════════════════
//  ROUTE: CHECK TOOLS
// ════════════════════════════════════════════════════════════════
if (($_GET['action'] ?? '') === 'check') {
    header('Content-Type: application/json');
    $disabled = array_map('trim', explode(',', ini_get('disable_functions') ?? ''));
    $ok_fns   = !in_array('proc_open', $disabled) && !in_array('exec', $disabled);

    $tools_list = ['subfinder','gau','waybackurls','hakrawler','katana','urlfinder','paramspider','nuclei'];
    $tools_res  = [];
    foreach ($tools_list as $k) {
        if ($k === 'paramspider') {
            $ps = find_paramspider();
            $tools_res[$k] = ['found' => $ps['type'] !== 'none', 'path' => $ps['cmd'] ?: 'NOT FOUND', 'note' => $ps['type']];
        } else {
            $p = find_bin($k);
            $tools_res[$k] = ['found' => $p !== '', 'path' => $p ?: 'NOT FOUND'];
        }
    }

    // ── Cek nuclei templates ─────────────────────────────────────────────
    $rh = $GLOBALS['_real_home'] ?? getenv('HOME') ?? '/root';
    $tpl_locs = [
        '/root/nuclei-templates',
        $rh . '/nuclei-templates',
        RECON_HOME . '/nuclei-templates',
        '/home/www-data/nuclei-templates',
        '/opt/nuclei-templates',
    ];
    $nuclei_tpl = ['found'=>false,'path'=>'','count'=>0,'hint'=>''];
    foreach ($tpl_locs as $td) {
        if (is_dir($td)) {
            $items = @scandir($td);
            $cnt   = $items ? max(0, count($items) - 2) : 0;
            if ($cnt > 5) {
                $nuclei_tpl = ['found'=>true,'path'=>$td,'count'=>$cnt,'hint'=>''];
                break;
            }
        }
    }
    if (!$nuclei_tpl['found']) {
        $nuclei_tpl['hint'] = 'Jalankan: nuclei -update-templates   (butuh koneksi internet)';
    }

    echo json_encode([
        'php'   => [
            'ver'       => phpversion(),
            'fns_ok'    => $ok_fns,
            'blocked'   => array_values(array_filter($disabled, fn($f) => in_array($f, ['proc_open','exec','shell_exec']))),
            'dir_ok'    => ensure_dir(),
            'dir'       => OUTPUT_DIR,
            'home_ok'   => is_dir(RECON_HOME) && is_writable(RECON_HOME),
            'home_dir'  => RECON_HOME,
            'php_user'  => function_exists('posix_getpwuid') ? (posix_getpwuid(posix_getuid())['name'] ?? 'unknown') : get_current_user(),
            'real_home' => $rh,
        ],
        'tools'      => $tools_res,
        'nuclei_tpl' => $nuclei_tpl,
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    exit;
}

// ════════════════════════════════════════════════════════════════
//  ROUTE: DOWNLOAD
// ════════════════════════════════════════════════════════════════
// ════════════════════════════════════════════════════════════════
//  ROUTE: DOWNLOAD .TXT FILE
// ════════════════════════════════════════════════════════════════
if (($_GET['action'] ?? '') === 'dl') {
    $f = basename(preg_replace('/[^a-zA-Z0-9_.\-]/', '', $_GET['f'] ?? ''));
    $p = OUTPUT_DIR . '/' . $f;
    if ($f && file_exists($p) && strpos(realpath($p), realpath(OUTPUT_DIR)) === 0) {
        header('Content-Type: text/plain; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . $f . '"');
        header('Content-Length: ' . filesize($p));
        readfile($p);
    } else { http_response_code(404); echo 'Not found'; }
    exit;
}

// ════════════════════════════════════════════════════════════════
//  ROUTE: BUILD & DOWNLOAD HTML REPORT
// ════════════════════════════════════════════════════════════════
if (($_GET['action'] ?? '') === 'dl_html') {
    header('Content-Type: application/json');
    $raw  = file_get_contents('php://input');
    $data = json_decode($raw, true);
    if (!$data || empty($data['tools'])) {
        echo json_encode(['ok'=>false,'msg'=>'No data']); exit;
    }
    $target  = htmlspecialchars($data['target']  ?? 'unknown', ENT_QUOTES);
    $scan_id = htmlspecialchars($data['scan_id'] ?? date('Ymd_His'), ENT_QUOTES);
    $ts      = date('d M Y H:i:s');
    $tools   = $data['tools'];
    $total   = array_sum(array_map('count', $tools));
    $tool_labels = [
        'subfinder'   => ['label'=>'Subdomains',    'icon'=>'🔍','color'=>'#00d4ff'],
        'gau'         => ['label'=>'GAU URLs',       'icon'=>'🌐','color'=>'#7c3aed'],
        'waybackurls' => ['label'=>'Wayback URLs',   'icon'=>'📜','color'=>'#f59e0b'],
        'hakrawler'   => ['label'=>'Crawled URLs',   'icon'=>'🕷️','color'=>'#ef4444'],
        'katana'      => ['label'=>'Katana URLs',    'icon'=>'⚔️','color'=>'#10b981'],
        'urlfinder'   => ['label'=>'Found URLs',     'icon'=>'🔗','color'=>'#ec4899'],
        'paramspider' => ['label'=>'Parameters',     'icon'=>'🕸️','color'=>'#f97316'],
        'nuclei'      => ['label'=>'Vulnerabilities','icon'=>'☢️','color'=>'#22c55e'],
    ];

    ob_start();
    ?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WebRecon Report — <?=$target?></title>
<style>
  :root{--bg:#0d1117;--bg2:#161b22;--bg3:#21262d;--c:#e6edf3;--dim:#8b949e;--acc:#00d4ff;--ok:#22c55e;--warn:#f59e0b;--err:#ef4444;--crit:#ff3b5c;--high:#f97316;--med:#facc15;--low:#4ade80}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);color:var(--c);font-family:'JetBrains Mono',Consolas,monospace;font-size:13px;line-height:1.6;padding-bottom:60px}
  a{color:var(--acc);text-decoration:none}a:hover{text-decoration:underline}
  .hdr{background:linear-gradient(135deg,#0f2027,#203a43,#2c5364);padding:32px 40px;border-bottom:2px solid #30363d}
  .hdr h1{font-size:1.6rem;color:var(--acc);text-shadow:0 0 12px rgba(0,212,255,.35)}
  .hdr .sub{color:var(--dim);margin-top:4px;font-size:.8rem}
  .meta{display:flex;gap:12px;margin-top:16px;flex-wrap:wrap}
  .meta .chip{background:rgba(255,255,255,.06);border:1px solid #30363d;border-radius:6px;padding:5px 14px;font-size:.75rem}
  .meta .val{color:var(--acc);font-weight:700}
  .wrap{max-width:1100px;margin:0 auto;padding:28px 24px}
  /* stats */
  .sg{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;padding:20px}
  .sc{background:var(--bg3);border:1px solid #30363d;border-radius:8px;padding:16px;text-align:center;transition:.2s}
  .sc:hover{border-color:var(--acc)}
  .sn{font-size:1.9rem;font-weight:900}
  .sl{font-size:.7rem;color:var(--dim);margin-top:4px;text-transform:uppercase;letter-spacing:.08em}
  /* toc */
  .toc{background:var(--bg2);border:1px solid #30363d;border-radius:10px;padding:20px 24px;margin:20px 0}
  .toc h2{font-size:.8rem;color:var(--dim);text-transform:uppercase;letter-spacing:.1em;margin-bottom:12px}
  .toc ul{list-style:none;display:flex;flex-wrap:wrap;gap:8px}
  .toc a{background:var(--bg3);border:1px solid #30363d;border-radius:6px;padding:5px 14px;color:var(--c);font-size:.78rem;transition:.2s}
  .toc a:hover{border-color:var(--acc);color:var(--acc)}
  /* section */
  .sec{background:var(--bg2);border:1px solid #30363d;border-radius:10px;margin-bottom:20px;overflow:hidden}
  .sh{padding:14px 20px;display:flex;align-items:center;gap:10px;background:var(--bg3);border-bottom:1px solid #30363d}
  .st{font-size:1rem;font-weight:700}
  .scnt{margin-left:auto;background:rgba(0,212,255,.1);color:var(--acc);border-radius:20px;padding:3px 12px;font-size:.75rem}
  /* table */
  .tbl{width:100%;border-collapse:collapse;font-size:.78rem}
  .tbl th{background:var(--bg3);padding:8px 14px;text-align:left;color:var(--dim);border-bottom:1px solid #30363d;white-space:nowrap}
  .tbl td{padding:7px 14px;border-bottom:1px solid #21262d;word-break:break-all}
  .tbl tr:hover td{background:rgba(255,255,255,.025)}
  /* nuclei severity */
  .n-crit{color:#ff3b5c;font-weight:700}.n-high{color:#f97316;font-weight:700}
  .n-med{color:#facc15}.n-low{color:#4ade80}.n-info{color:var(--dim)}
  .badge{display:inline-block;border-radius:4px;padding:2px 10px;font-size:.7rem;font-weight:700;margin:10px 20px 4px}
  .b-critical{background:rgba(255,59,92,.15);color:#ff3b5c;border:1px solid rgba(255,59,92,.3)}
  .b-high{background:rgba(249,115,22,.15);color:#f97316;border:1px solid rgba(249,115,22,.3)}
  .b-medium{background:rgba(250,204,21,.15);color:#facc15;border:1px solid rgba(250,204,21,.3)}
  .b-low{background:rgba(74,222,128,.15);color:#4ade80;border:1px solid rgba(74,222,128,.3)}
  .b-info{background:rgba(139,148,158,.1);color:var(--dim);border:1px solid #30363d}
  /* param highlight */
  .param-base{color:var(--c)}.param-q{color:#f97316}
  footer{text-align:center;padding:24px;color:var(--dim);font-size:.72rem;border-top:1px solid #30363d;margin-top:32px}
  @media print{body{background:#fff;color:#000}.hdr{background:#1a1a2e}}
  @media(max-width:600px){.hdr{padding:18px 16px}.wrap{padding:16px}}

/* ── history cards ─────────────────────────────────── */
.hcard { background:rgba(255,255,255,.03);border:1px solid rgba(255,255,255,.08);border-radius:8px;padding:12px 14px;margin-bottom:10px;transition:.2s; }
.hcard:hover { border-color:rgba(0,212,255,.35);background:rgba(0,212,255,.04); }
.hcard-head { display:flex;align-items:center;gap:10px;flex-wrap:wrap; }
.hcard-sid  { font-size:.7rem;color:var(--dim);font-family:monospace; }
.hcard-tgt  { font-weight:700;color:#00d4ff;font-size:.9rem; }
.hcard-ts   { font-size:.7rem;color:var(--dim);margin-left:auto; }
.hcard-tools{ display:flex;flex-wrap:wrap;gap:5px;margin-top:8px; }
.htool      { background:rgba(255,255,255,.05);border-radius:4px;padding:2px 8px;font-size:.68rem;color:var(--dim);cursor:pointer;border:1px solid rgba(255,255,255,.08);transition:.15s; }
.htool:hover{ background:rgba(0,212,255,.1);color:#00d4ff;border-color:#00d4ff; }
.htool.zero { opacity:.4; }
.hcard-acts { display:flex;gap:6px;margin-top:8px;flex-wrap:wrap; }
.hcard-del  { color:#ef4444 !important;border-color:#ef4444 !important; }
@keyframes pulse { 0%,100%{opacity:1;transform:scale(1)} 50%{opacity:.6;transform:scale(1.3)} }
/* ── history detail overlay ── */
#hist-detail { position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,.8);z-index:8888;overflow:auto;padding:20px; }
.hd-inner   { max-width:900px;margin:0 auto;background:#0f0f17;border:1px solid rgba(0,212,255,.3);border-radius:12px;padding:20px; }

</style>
</head>
<body>
<div class="hdr">
  <h1>⚡ WebRecon Suite — Reconnaissance Report</h1>
  <div class="sub">Generated by WebRecon Suite v<?=APP_VER?> &nbsp;|&nbsp; <?=$ts?></div>
  <div class="meta">
    <div class="chip">🎯 Target: <span class="val"><?=$target?></span></div>
    <div class="chip">🆔 Scan ID: <span class="val"><?=$scan_id?></span></div>
    <div class="chip">📊 Total Findings: <span class="val"><?=$total?></span></div>
    <div class="chip">🛠️ Tools Used: <span class="val"><?=count($tools)?></span></div>
  </div>
</div>
<div class="wrap">

<!-- STATISTICS -->
<div class="sec">
  <div class="sh"><span style="font-size:1.1rem">📊</span><span class="st">Ringkasan Statistik</span></div>
  <div class="sg">
    <?php foreach ($tools as $tn => $lines):
      $lbl = $tool_labels[$tn] ?? ['label'=>ucfirst($tn),'icon'=>'🔧','color'=>'#888'];
      $cnt = count($lines);
    ?>
    <div class="sc"><div class="sn" style="color:<?=$lbl['color']?>"><?=$cnt?></div>
    <div class="sl"><?=$lbl['icon']?> <?=$lbl['label']?></div></div>
    <?php endforeach; ?>
  </div>
</div>

<!-- TABLE OF CONTENTS -->
<div class="toc"><h2>📋 Daftar Isi</h2><ul>
  <?php foreach ($tools as $tn => $lines): if (!count($lines)) continue;
    $lbl = $tool_labels[$tn] ?? ['label'=>ucfirst($tn),'icon'=>'🔧'];
  ?>
  <li><a href="#sec-<?=$tn?>"><?=$lbl['icon']?> <?=$lbl['label']?> (<?=count($lines)?>)</a></li>
  <?php endforeach; ?>
</ul></div>

<!-- PER-TOOL SECTIONS -->
<?php foreach ($tools as $tn => $lines): if (!count($lines)) continue;
  $lbl = $tool_labels[$tn] ?? ['label'=>ucfirst($tn),'icon'=>'🔧','color'=>'#888'];
?>
<div class="sec" id="sec-<?=$tn?>">
  <div class="sh">
    <span style="font-size:1.1rem"><?=$lbl['icon']?></span>
    <span class="st" style="color:<?=$lbl['color']?>"><?=$lbl['label']?></span>
    <span class="scnt"><?=count($lines)?> results</span>
  </div>
  <?php if ($tn === 'nuclei'): ?>
    <?php
      $sev = ['critical'=>[],'high'=>[],'medium'=>[],'low'=>[],'info'=>[]];
      foreach ($lines as $l) {
        if (preg_match('/\[critical\]/i',$l))      $sev['critical'][] = $l;
        elseif (preg_match('/\[high\]/i',$l))      $sev['high'][]     = $l;
        elseif (preg_match('/\[medium\]/i',$l))    $sev['medium'][]   = $l;
        elseif (preg_match('/\[low\]/i',$l))       $sev['low'][]      = $l;
        else                                        $sev['info'][]     = $l;
      }
    ?>
    <?php foreach ($sev as $sv => $sl): if (!count($sl)) continue; ?>
    <span class="badge b-<?=$sv?>"><?=strtoupper($sv)?> (<?=count($sl)?>)</span>
    <table class="tbl"><thead><tr><th>#</th><th>Finding</th></tr></thead><tbody>
    <?php foreach ($sl as $i => $l): ?>
      <tr><td class="n-<?=$sv?>"><?=$i+1?></td><td class="n-<?=$sv?>"><?=htmlspecialchars($l,ENT_QUOTES)?></td></tr>
    <?php endforeach; ?>
    </tbody></table>
    <?php endforeach; ?>

  <?php elseif ($tn === 'subfinder'): ?>
    <table class="tbl"><thead><tr><th>#</th><th>Subdomain</th></tr></thead><tbody>
    <?php foreach ($lines as $i => $l): $le=htmlspecialchars($l,ENT_QUOTES); ?>
      <tr><td><?=$i+1?></td><td><a href="https://<?=$le?>" target="_blank"><?=$le?></a></td></tr>
    <?php endforeach; ?>
    </tbody></table>

  <?php elseif ($tn === 'paramspider'): ?>
    <table class="tbl"><thead><tr><th>#</th><th>URL</th><th>Params</th></tr></thead><tbody>
    <?php foreach ($lines as $i => $l):
      $le = htmlspecialchars($l, ENT_QUOTES);
      $qpos = strpos($le, '?');
      $base = $qpos !== false ? substr($le,0,$qpos) : $le;
      $par  = $qpos !== false ? '?'.substr($le,$qpos+1) : '';
    ?>
      <tr><td><?=$i+1?></td><td><span class="param-base"><?=$base?></span></td>
      <td><span class="param-q"><?=$par?></span></td></tr>
    <?php endforeach; ?>
    </tbody></table>

  <?php else: ?>
    <table class="tbl"><thead><tr><th>#</th><th>URL / Host</th></tr></thead><tbody>
    <?php foreach ($lines as $i => $l):
      $le = htmlspecialchars($l, ENT_QUOTES);
      $isUrl = (strpos($le,'http') === 0);
    ?>
      <tr><td><?=$i+1?></td>
      <td><?= $isUrl ? "<a href=\"{$le}\" target=\"_blank\">{$le}</a>" : $le ?></td></tr>
    <?php endforeach; ?>
    </tbody></table>
  <?php endif; ?>
</div>
<?php endforeach; ?>

<footer>WebRecon Suite v<?=APP_VER?> &nbsp;·&nbsp; <?=$ts?> &nbsp;·&nbsp; <?=$total?> total results for <?=$target?></footer>
</div>
</body></html>
    <?php
    $html = ob_get_clean();
    ensure_dir();
    $fname = $scan_id . '_report.html';
    $fpath = OUTPUT_DIR . '/' . $fname;
    file_put_contents($fpath, $html);
    echo json_encode(['ok'=>true,'file'=>$fname,'bytes'=>strlen($html)]);
    exit;
}

// ════════════════════════════════════════════════════════════════
//  ROUTE: SERVE SAVED HTML REPORT
// ════════════════════════════════════════════════════════════════
if (($_GET['action'] ?? '') === 'dl_html_file') {
    $f = basename(preg_replace('/[^a-zA-Z0-9_.\-]/', '', $_GET['f'] ?? ''));
    $p = OUTPUT_DIR . '/' . $f;
    if ($f && file_exists($p) && strpos(realpath($p), realpath(OUTPUT_DIR)) === 0 && str_ends_with($f,'.html')) {
        header('Content-Type: text/html; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . $f . '"');
        header('Content-Length: ' . filesize($p));
        readfile($p);
    } else { http_response_code(404); echo 'Not found'; }
    exit;
}


// ════════════════════════════════════════════════════════════════
//  ROUTE: SCAN HISTORY LIST
// ════════════════════════════════════════════════════════════════
if (($_GET['action'] ?? '') === 'history') {
    header('Content-Type: application/json');
    $scans = [];
    if (is_dir(OUTPUT_DIR)) {
        // Group files by sid: YYYYMMDD_HHMMSS
        $files = glob(OUTPUT_DIR . '/[0-9]*_[0-9]*_*.txt') ?: [];
        $groups = [];
        foreach ($files as $fp) {
            $bn = basename($fp);
            // Match sid = first two segments: date_time
            if (preg_match('/^(\d{8}_\d{6})_(.+)\.txt$/', $bn, $m)) {
                $sid  = $m[1];
                $tool = $m[2];
                $size = filesize($fp);
                $lines = $size > 0 ? (int)shell_exec("wc -l < " . escapeshellarg($fp)) : 0;
                if (!isset($groups[$sid])) {
                    $groups[$sid] = [
                        'sid'    => $sid,
                        'ts'     => substr($sid,0,4).'-'.substr($sid,4,2).'-'.substr($sid,6,2)
                                    .' '.substr($sid,9,2).':'.substr($sid,11,2).':'.substr($sid,13,2),
                        'tools'  => [],
                        'total'  => 0,
                        'target' => '',
                    ];
                }
                $groups[$sid]['tools'][$tool] = ['lines'=>(int)$lines,'file'=>$bn,'size'=>$size];
                $groups[$sid]['total'] += (int)$lines;
                // Try to get target from meta file
                if (!$groups[$sid]['target']) {
                    $meta = OUTPUT_DIR . '/' . $sid . '_meta.json';
                    if (file_exists($meta)) {
                        $md = json_decode(file_get_contents($meta), true);
                        $groups[$sid]['target'] = $md['target'] ?? '';
                    }
                }
            }
        }
        // Sort by sid desc (newest first)
        krsort($groups);
        $scans = array_values($groups);
    }
    echo json_encode(['ok'=>true,'scans'=>$scans]);
    exit;
}

// ════════════════════════════════════════════════════════════════
//  ROUTE: SAVE SCAN METADATA (target + tool list)
// ════════════════════════════════════════════════════════════════
if (($_GET['action'] ?? '') === 'save_meta') {
    header('Content-Type: application/json');
    $body = json_decode(file_get_contents('php://input'), true);
    $sid    = preg_replace('/[^a-zA-Z0-9_\-]/', '', $body['sid']    ?? '');
    $target = preg_replace('/[^a-zA-Z0-9._\-]/', '', $body['target'] ?? '');
    $tools  = array_map(fn($t)=>preg_replace('/[^a-z_]/','',$t), (array)($body['tools'] ?? []));
    if (!$sid || !$target) { echo json_encode(['ok'=>false,'msg'=>'missing params']); exit; }
    ensure_dir();
    $meta = ['sid'=>$sid,'target'=>$target,'tools'=>$tools,'ts'=>date('c')];
    file_put_contents(OUTPUT_DIR . '/' . $sid . '_meta.json', json_encode($meta));
    echo json_encode(['ok'=>true]);
    exit;
}

// ════════════════════════════════════════════════════════════════
//  ROUTE: BACKGROUND STATUS (poll active scans)
// ════════════════════════════════════════════════════════════════
if (($_GET['action'] ?? '') === 'bg_status') {
    header('Content-Type: application/json');
    $sid = preg_replace('/[^a-zA-Z0-9_\-]/', '', $_GET['sid'] ?? '');
    if (!$sid) { echo json_encode(['ok'=>false,'msg'=>'no sid']); exit; }

    $meta_f = OUTPUT_DIR . '/' . $sid . '_meta.json';
    $meta   = file_exists($meta_f) ? json_decode(file_get_contents($meta_f), true) : [];
    $tools  = $meta['tools'] ?? [];

    $result = [];
    foreach ($tools as $tool) {
        $fp    = OUTPUT_DIR . '/' . $sid . '_' . $tool . '.txt';
        $lines = 0;
        $done  = false;
        if (file_exists($fp)) {
            $lines = (int)shell_exec("wc -l < " . escapeshellarg($fp));
            // Heuristic: file not modified in last 3s = probably done
            $done = (time() - filemtime($fp)) > 3;
        }
        $result[$tool] = ['lines'=>$lines,'done'=>$done,'file'=>basename($fp)];
    }
    echo json_encode(['ok'=>true,'sid'=>$sid,'target'=>$meta['target']??'','tools'=>$result]);
    exit;
}

// ════════════════════════════════════════════════════════════════
//  ROUTE: READ TXT RESULT FILE (for history viewer)
// ════════════════════════════════════════════════════════════════
if (($_GET['action'] ?? '') === 'read_result') {
    header('Content-Type: application/json');
    $f = basename(preg_replace('/[^a-zA-Z0-9_.\-]/', '', $_GET['f'] ?? ''));
    $p = OUTPUT_DIR . '/' . $f;
    if ($f && file_exists($p) && strpos(realpath($p), realpath(OUTPUT_DIR)) === 0 && str_ends_with($f,'.txt')) {
        $lines = file($p, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        echo json_encode(['ok'=>true,'lines'=>$lines,'count'=>count($lines)]);
    } else {
        echo json_encode(['ok'=>false,'msg'=>'file not found']);
    }
    exit;
}

// ════════════════════════════════════════════════════════════════
//  ROUTE: DELETE HISTORY SCAN
// ════════════════════════════════════════════════════════════════
if (($_GET['action'] ?? '') === 'del_history') {
    header('Content-Type: application/json');
    $body = json_decode(file_get_contents('php://input'), true);
    $sid  = preg_replace('/[^a-zA-Z0-9_\-]/', '', $body['sid'] ?? '');
    if (!$sid) { echo json_encode(['ok'=>false,'msg'=>'no sid']); exit; }
    $deleted = 0;
    foreach (glob(OUTPUT_DIR . '/' . $sid . '_*.{txt,json,html}', GLOB_BRACE) ?: [] as $fp) {
        if (unlink($fp)) $deleted++;
    }
    echo json_encode(['ok'=>true,'deleted'=>$deleted]);
    exit;
}

// ════════════════════════════════════════════════════════════════
//  TOOLS METADATA (untuk JS)
// ════════════════════════════════════════════════════════════════
$JS_TOOLS = [
    'subfinder'   => ['label'=>'Subfinder',   'icon'=>'🔍','color'=>'#00d4ff','desc'=>'Subdomain discovery'],
    'gau'         => ['label'=>'GAU',         'icon'=>'🌐','color'=>'#7c3aed','desc'=>'Get All URLs'],
    'waybackurls' => ['label'=>'Waybackurls', 'icon'=>'📜','color'=>'#f59e0b','desc'=>'Wayback Machine URLs'],
    'hakrawler'   => ['label'=>'Hakrawler',   'icon'=>'🕷️','color'=>'#ef4444','desc'=>'Fast web crawler'],
    'katana'      => ['label'=>'Katana',      'icon'=>'⚔️','color'=>'#10b981','desc'=>'Next-gen crawler'],
    'urlfinder'   => ['label'=>'URLFinder',   'icon'=>'🔗','color'=>'#ec4899','desc'=>'JS/HTML URL extractor'],
    'paramspider' => ['label'=>'ParamSpider', 'icon'=>'🕸️','color'=>'#f97316','desc'=>'Parameter discovery'],
    'nuclei'      => ['label'=>'Nuclei',      'icon'=>'☢️','color'=>'#22c55e','desc'=>'Vuln scanner'],
];
$TOOLS_JSON = json_encode($JS_TOOLS, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG);

// ════════════════════════════════════════════════════════════════
//  HTML
// ════════════════════════════════════════════════════════════════
?><!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>⚡ WebRecon Suite v<?=APP_VER?></title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#07111e;--bg2:#0c1a2e;--bg3:#111f35;--bg4:#172944;
  --bd:#1b2e47;--bd2:#243d5e;
  --txt:#b8d0ec;--dim:#506a88;
  --g:#00e87a;--c:#00d4ff;--r:#ff3d5c;
  --y:#ffcc00;--p:#a855f7;--o:#ff7a30;
  --gd:rgba(0,232,122,.08);--cd:rgba(0,212,255,.08);--rd:rgba(255,61,92,.08);
}
html{font-size:14px}
body{background:var(--bg);color:var(--txt);font-family:'Courier New',monospace;min-height:100vh}
::-webkit-scrollbar{width:5px;height:5px}
::-webkit-scrollbar-track{background:var(--bg)}
::-webkit-scrollbar-thumb{background:var(--bd2);border-radius:3px}

/* ─ header ─ */
.hdr{background:linear-gradient(90deg,#020c18,#0a1828,#020c18);
  border-bottom:1px solid var(--bd);padding:12px 24px;
  display:flex;align-items:center;gap:14px;
  position:sticky;top:0;z-index:200;box-shadow:0 2px 20px rgba(0,0,0,.7)}
.logo{font-size:1.3rem;font-weight:900;letter-spacing:3px;
  background:linear-gradient(90deg,var(--g),var(--c));
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.logo-s{font-size:.58rem;color:var(--dim);letter-spacing:4px;margin-top:2px}
.hdr-r{margin-left:auto;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.bdg{padding:3px 8px;border-radius:20px;font-size:.58rem;letter-spacing:1px;
  text-transform:uppercase;border:1px solid;white-space:nowrap}
.bg{color:var(--g);border-color:var(--g);background:var(--gd)}
.bc{color:var(--c);border-color:var(--c);background:var(--cd)}
.br{color:var(--r);border-color:var(--r);background:var(--rd)}
.by{color:var(--y);border-color:var(--y);background:rgba(255,204,0,.08)}
.bx{color:var(--dim);border-color:var(--bd2);background:rgba(255,255,255,.03)}

/* ─ layout ─ */
.w{max-width:1380px;margin:0 auto;padding:18px 14px}
.g2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.g4{display:grid;grid-template-columns:repeat(4,1fr);gap:9px}
@media(max-width:900px){.g2{grid-template-columns:1fr}.g4{grid-template-columns:1fr 1fr}}
@media(max-width:480px){.g4{grid-template-columns:1fr}}

/* ─ card ─ */
.card{background:var(--bg2);border:1px solid var(--bd);border-radius:10px;
  padding:16px;position:relative;overflow:hidden;margin-bottom:16px}
.card::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;
  background:linear-gradient(90deg,var(--g),var(--c))}
.ct{font-size:.63rem;letter-spacing:3px;text-transform:uppercase;color:var(--dim);
  margin-bottom:12px;display:flex;align-items:center;justify-content:space-between;gap:8px}
.ct-l{display:flex;align-items:center;gap:6px}

/* ─ input ─ */
.lbl{display:block;font-size:.6rem;letter-spacing:2px;text-transform:uppercase;
  color:var(--dim);margin-bottom:5px}
.inp{width:100%;background:var(--bg);border:1px solid var(--bd);border-radius:7px;
  color:var(--c);font-family:inherit;font-size:.88rem;padding:9px 13px;
  outline:none;transition:border-color .2s,box-shadow .2s}
.inp:focus{border-color:var(--c);box-shadow:0 0 0 3px var(--cd)}
.inp::placeholder{color:var(--dim)}
.ig{margin-bottom:11px}

/* ─ tool cards ─ */
.tc{background:var(--bg3);border:1px solid var(--bd);border-radius:9px;
  padding:11px 10px;cursor:pointer;transition:all .15s;user-select:none;
  position:relative;display:flex;flex-direction:column;gap:3px}
.tc:hover{border-color:var(--bd2);background:var(--bg4)}
.tc.sel{border-color:var(--g);background:rgba(0,232,122,.06);
  box-shadow:0 0 10px rgba(0,232,122,.1)}
.tc.sel::after{content:'✓';position:absolute;top:6px;right:8px;
  color:var(--g);font-size:.7rem;font-weight:bold}
.tc.unav{opacity:.35;cursor:not-allowed;pointer-events:none}
.tc.running{border-color:var(--c)!important;background:rgba(0,212,255,.05)!important}
.tc.done-ok{border-color:var(--g)!important}
.tc.done-err{border-color:var(--r)!important}
.ti{font-size:1.1rem;line-height:1}
.tn{font-size:.77rem;font-weight:bold}
.td{font-size:.58rem;color:var(--dim)}
.ts{font-size:.57rem;margin-top:2px}

/* ─ stats ─ */
.sg{display:grid;grid-template-columns:repeat(4,1fr);gap:9px}
@media(max-width:600px){.sg{grid-template-columns:1fr 1fr}}
.st{background:var(--bg3);border:1px solid var(--bd);border-radius:8px;padding:11px;text-align:center}
.sn{font-size:1.5rem;font-weight:900;line-height:1}
.sl{font-size:.56rem;color:var(--dim);letter-spacing:2px;text-transform:uppercase;margin-top:3px}
.cu{color:var(--c)}.cs{color:var(--p)}.cp{color:var(--o)}.cv{color:var(--r)}

/* ─ progress ─ */
.pw{background:var(--bg);border-radius:5px;height:6px;overflow:hidden;margin:9px 0;border:1px solid var(--bd)}
.pf{height:100%;border-radius:5px;background:linear-gradient(90deg,var(--g),var(--c));transition:width .4s ease;width:0%}
.pi{display:flex;justify-content:space-between;font-size:.62rem;color:var(--dim)}

/* ─ Process Monitor ─ */
.pm{background:var(--bg);border:1px solid var(--bd);border-radius:9px;
  padding:12px;margin-top:12px;display:none}
.pm.show{display:block}
.pm-title{font-size:.62rem;letter-spacing:2px;text-transform:uppercase;
  color:var(--dim);margin-bottom:10px}
.pm-row{display:flex;align-items:center;gap:10px;padding:5px 0;
  border-bottom:1px solid rgba(27,46,71,.5);font-size:.72rem}
.pm-row:last-child{border-bottom:none}
.pm-icon{width:22px;text-align:center;font-size:1rem;flex-shrink:0}
.pm-name{width:90px;flex-shrink:0}
.pm-bar-wrap{flex:1;background:rgba(27,46,71,.5);border-radius:3px;height:5px;overflow:hidden}
.pm-bar{height:100%;border-radius:3px;transition:width .3s}
.pm-bar.run{background:linear-gradient(90deg,var(--c),var(--g));animation:shimmer 1.5s infinite}
.pm-bar.ok{background:var(--g)}
.pm-bar.err{background:var(--r)}
.pm-bar.q{background:var(--bd2)}
.pm-meta{width:120px;text-align:right;flex-shrink:0;color:var(--dim)}
.pm-status{width:70px;text-align:center;flex-shrink:0}
@keyframes shimmer{0%{opacity:.7}50%{opacity:1}100%{opacity:.7}}

/* ─ Live Process Box ─ */
.lpb{background:linear-gradient(135deg,rgba(0,212,255,.04),rgba(0,232,122,.04));
  border:1px solid var(--bd2);border-radius:8px;padding:12px;margin-bottom:12px;
  display:none;align-items:center;gap:14px}
.lpb.show{display:flex}
.lpb-spinner{width:32px;height:32px;border:2px solid var(--bd2);
  border-top-color:var(--c);border-radius:50%;animation:spin .7s linear infinite;flex-shrink:0}
.lpb-info{flex:1}
.lpb-tool{font-size:.82rem;font-weight:bold;color:var(--c)}
.lpb-sub{font-size:.65rem;color:var(--dim);margin-top:2px}
.lpb-stats{display:flex;gap:14px;margin-top:6px}
.lpb-stat{font-size:.65rem}
.lpb-stat .v{color:var(--g);font-weight:bold}

/* ─ buttons ─ */
.btn{display:inline-flex;align-items:center;gap:6px;padding:8px 16px;
  border-radius:7px;font-family:inherit;font-size:.72rem;font-weight:bold;
  letter-spacing:1px;text-transform:uppercase;cursor:pointer;
  border:1px solid transparent;transition:all .15s;outline:none;white-space:nowrap}
.bp{background:linear-gradient(135deg,#00c060,#00c4ee);color:#000;
  box-shadow:0 3px 14px rgba(0,196,238,.2)}
.bp:hover:not(:disabled){box-shadow:0 3px 24px rgba(0,196,238,.45);transform:translateY(-1px)}
.bp:disabled{opacity:.4;cursor:not-allowed;transform:none}
.bd_{background:var(--rd);color:var(--r);border-color:var(--r)}
.bd_:hover{background:rgba(255,61,92,.2)}
.bx_{background:transparent;color:var(--dim);border-color:var(--bd)}
.bx_:hover{color:var(--txt);border-color:var(--bd2)}
.bs{padding:4px 10px;font-size:.62rem}
.br_{display:flex;gap:7px;flex-wrap:wrap;align-items:center;margin-top:12px}

/* ─ terminal ─ */
.ttbar{background:var(--bg);border:1px solid var(--bd);border-bottom:none;
  border-radius:9px 9px 0 0;display:flex;align-items:center;gap:7px;padding:7px 12px;font-size:.65rem;color:var(--dim)}
.dot{width:9px;height:9px;border-radius:50%}
.dr{background:#ff5f57}.dy{background:#febc2e}.dg{background:#28c840}
.ttabs{display:flex;gap:3px;flex-wrap:wrap;padding:0 12px;
  background:var(--bg);border-left:1px solid var(--bd);border-right:1px solid var(--bd)}
.ttab{padding:6px 11px;background:transparent;border:none;
  border-bottom:2px solid transparent;color:var(--dim);font-family:inherit;
  font-size:.62rem;letter-spacing:1px;text-transform:uppercase;
  cursor:pointer;transition:all .15s;white-space:nowrap}
.ttab:hover{color:var(--txt)}
.ttab.act{color:var(--c);border-bottom-color:var(--c)}
.tc-cnt{display:inline-block;background:var(--cd);color:var(--c);
  border-radius:10px;padding:0 5px;font-size:.55rem;margin-left:3px}
.ttab.htab{display:none}
.tbd{background:var(--bg3);border:1px solid var(--bd);border-top:none;
  border-radius:0 0 9px 9px;min-height:320px;max-height:500px;overflow-y:auto;
  padding:11px 13px;font-size:.73rem;line-height:1.75}
.tp{display:none}.tp.act{display:block}
.tl{white-space:pre-wrap;word-break:break-all;padding:0}
.to{color:#88d888}.te{color:#f87171}.ti_{color:var(--c)}
.tok{color:var(--g);font-weight:bold}.tcmd{color:var(--y)}
.tdim{color:var(--dim);font-size:.66rem}.twrn{color:var(--o)}
/* Nuclei severity colors */
.nc{color:#ff004d;font-weight:bold}.nh{color:#ff3d5c}
.nm{color:var(--y)}.nl{color:var(--g)}.ni{color:var(--c)}
.cursor{display:inline-block;width:7px;height:13px;
  background:var(--g);animation:blink 1s step-end infinite;vertical-align:middle}

/* ─ results ─ */
/* ─ live result stream ─ */
.lr-wrap{transition:border-color .3s}
.lr-wrap.lr-running{border-color:rgba(0,212,255,.45)!important;box-shadow:0 0 0 1px rgba(0,212,255,.12)}
.lr-wrap.lr-done{border-color:rgba(34,197,94,.4)!important}
.lr-wrap.lr-err{border-color:rgba(239,68,68,.35)!important}
.lr-live-badge{display:inline-flex;align-items:center;gap:4px;background:rgba(0,212,255,.12);
  border:1px solid rgba(0,212,255,.35);border-radius:10px;padding:2px 8px;font-size:.6rem;
  color:#00d4ff;animation:pulse-badge 1.2s ease-in-out infinite}
@keyframes pulse-badge{0%,100%{opacity:1}50%{opacity:.5}}
.lr-done-badge{background:rgba(34,197,94,.12);border-color:rgba(34,197,94,.35);color:#22c55e;animation:none}
.lr-err-badge{background:rgba(239,68,68,.1);border-color:rgba(239,68,68,.3);color:#ef4444;animation:none}
.lr-cnt{font-size:.78rem;font-weight:700;color:var(--acc);min-width:32px;text-align:right}
.lr-body{max-height:320px;overflow-y:auto;scroll-behavior:smooth}
.lr-body.lr-auto-scroll{scroll-snap-type:y proximity}
.lr-ul{list-style:none;padding:0}
.lr-li{display:flex;align-items:baseline;gap:8px;padding:4px 13px;
  border-bottom:1px solid rgba(27,46,71,.3);animation:fadeIn .15s ease}
.lr-li:last-child{border-bottom:none}
.lr-li:hover{background:rgba(0,212,255,.03)}
@keyframes fadeIn{from{opacity:0;transform:translateY(-3px)}to{opacity:1;transform:none}}
.lr-num{color:var(--dim);font-size:.58rem;min-width:24px;text-align:right;flex-shrink:0}
.lr-txt{color:var(--c);flex:1;word-break:break-all;font-size:.74rem}
.lr-txt a{color:inherit;text-decoration:none}.lr-txt a:hover{text-decoration:underline;color:var(--acc)}
/* nuclei severity in live results */
.lr-crit{color:#ff3b5c;font-weight:700}.lr-high{color:#f97316;font-weight:700}
.lr-med{color:#facc15}.lr-low{color:#4ade80}.lr-info{color:var(--dim)}
.rc{background:var(--bg2);border:1px solid var(--bd);border-radius:9px;
  margin-bottom:11px;overflow:hidden}
.rh{display:flex;align-items:center;gap:9px;padding:10px 13px;
  background:var(--bg3);border-bottom:1px solid var(--bd);
  cursor:pointer;user-select:none;transition:background .15s}
.rh:hover{background:var(--bg4)}
.rt{font-size:.78rem;font-weight:bold;flex:1}
.rcnt{font-size:.62rem;color:var(--dim)}
.chev{color:var(--dim);transition:transform .2s;font-size:.65rem}
.rc.col .chev{transform:rotate(-90deg)}
.rc.col .rb{display:none}
.rb{max-height:300px;overflow-y:auto}
.rl{list-style:none}
.rl li{padding:5px 13px;border-bottom:1px solid rgba(27,46,71,.35);
  display:flex;align-items:center;gap:7px;font-size:.7rem;word-break:break-all}
.rl li:last-child{border-bottom:none}
.rl li:hover{background:rgba(0,212,255,.03)}
.rnum{color:var(--dim);font-size:.58rem;min-width:22px;text-align:right;flex-shrink:0}
.rurl{color:var(--c);flex:1}
.rurl a{color:inherit;text-decoration:none}
.rurl a:hover{text-decoration:underline}

/* ─ misc ─ */
.sep{border:none;border-top:1px solid var(--bd);margin:16px 0}
.gls{height:1px;background:linear-gradient(90deg,transparent,var(--c),transparent);margin:16px 0;opacity:.3}
.mt1{margin-top:7px}.mt2{margin-top:12px}.mt3{margin-top:18px}
.hidden{display:none!important}
.cg{color:var(--g)}.cr{color:var(--r)}.cc{color:var(--c)}
.cy{color:var(--y)}.cd{color:var(--dim)}.bold{font-weight:bold}
.tag{display:inline-block;padding:1px 6px;border-radius:4px;
  font-size:.56rem;letter-spacing:1px;text-transform:uppercase}
.tq{background:rgba(255,255,255,.04);color:var(--dim)}
.tr{background:var(--cd);color:var(--c)}
.to_{background:var(--gd);color:var(--g)}
.te_{background:var(--rd);color:var(--r)}

/* ─ info table ─ */
.it{width:100%;border-collapse:collapse;font-size:.7rem}
.it td{padding:5px 9px;border-bottom:1px solid var(--bd)}
.it td:first-child{color:var(--dim);width:42%}
.it td:last-child{font-weight:bold}

/* ─ toast ─ */
.toast{position:fixed;bottom:18px;right:18px;background:var(--bg3);
  border:1px solid var(--bd);border-radius:9px;padding:11px 15px;
  font-size:.73rem;z-index:9999;max-width:300px;box-shadow:0 8px 24px rgba(0,0,0,.5);
  display:none;animation:fin .25s ease}
.toast.show{display:block}
.tg_{border-left:3px solid var(--g)}.tr_{border-left:3px solid var(--r)}
.tc_{border-left:3px solid var(--c)}

@keyframes spin{to{transform:rotate(360deg)}}
@keyframes blink{50%{opacity:0}}
@keyframes fin{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
</style>
</head>
<body>

<!-- ══ HEADER ══════════════════════════════════════════════════════ -->
<header class="hdr">
  <div>
    <div class="logo">⚡ WEBRECON SUITE</div>
    <div class="logo-s">v<?=APP_VER?> — Real-Time Reconnaissance Framework</div>
  </div>
  <div class="hdr-r" id="hdr-r">
    <span class="bdg bc" id="b-time">--:--:--</span>
  </div>
</header>

<div class="w">

  <!-- ── System Check ────────────────────────────────────────── -->
  <div class="card">
    <div class="ct">
      <div class="ct-l">⚙️ <span>SYSTEM &amp; TOOLS CHECK</span></div>
      <button class="btn bx_ bs" onclick="doCheck()">↺ Refresh</button>
    </div>
    <div id="chk-body"><div class="tdim">Mendeteksi...</div></div>

    <!-- Install Guide (tampil saat ada tool tidak ditemukan) -->
    <div id="inst-guide" class="hidden mt2" style="background:rgba(255,61,92,.05);border:1px solid rgba(255,61,92,.3);border-radius:8px;padding:14px">
      <div style="font-size:.65rem;letter-spacing:2px;text-transform:uppercase;color:var(--r);margin-bottom:10px">⚠ TOOLS BELUM TERINSTALL — Jalankan perintah berikut:</div>
      <div id="inst-cmds" style="font-size:.72rem;line-height:2"></div>
      <div class="mt2" style="font-size:.65rem;color:var(--dim)">
        Setelah install Go tools: <code style="color:var(--y)">sudo cp ~/go/bin/* /usr/local/bin/</code>
        &nbsp;&nbsp;|&nbsp;&nbsp;
        Setelah install paramspider: <code style="color:var(--y)">sudo cp $(which paramspider) /usr/local/bin/ 2>/dev/null || sudo ln -sf ~/.local/bin/paramspider /usr/local/bin/</code>
        &nbsp;&nbsp;lalu&nbsp;&nbsp;<button class="btn bx_ bs" onclick="doCheck()">↺ Refresh Check</button>
      </div>
    </div>
  </div>

  <!-- ── Target + Stats ─────────────────────────────────────── -->
  <div class="g2">
    <div class="card">
      <div class="ct"><div class="ct-l">🎯 <span>TARGET</span></div></div>
      <div class="ig">
        <label class="lbl">Domain / URL</label>
        <input type="text" id="inp" class="inp" placeholder="example.com" autocomplete="off" spellcheck="false">
        <div id="hint" class="mt1" style="font-size:.63rem"></div>
      </div>
      <div class="ig">
        <label class="lbl">Mode Scan</label>
        <select id="mode" class="inp">
          <option value="passive">🛡 Passive — Wayback/Archive only</option>
          <option value="active" selected>⚡ Active — Full crawl (tanpa Nuclei)</option>
          <option value="full">☢️ Full — Semua tools + Nuclei</option>
        </select>
      </div>
    </div>

    <div class="card">
      <div class="ct"><div class="ct-l">📊 <span>STATISTIK</span></div></div>
      <div class="sg">
        <div class="st"><div class="sn cu" id="s-u">0</div><div class="sl">URLs</div></div>
        <div class="st"><div class="sn cs" id="s-s">0</div><div class="sl">Subs</div></div>
        <div class="st"><div class="sn cp" id="s-p">0</div><div class="sl">Params</div></div>
        <div class="st"><div class="sn cv" id="s-v">0</div><div class="sl">Vulns</div></div>
      </div>
      <div class="pw mt2"><div class="pf" id="pf"></div></div>
      <div class="pi"><span id="ptxt">Idle</span><span id="ptimer">00:00</span></div>
    </div>
  </div>

  <!-- ── Tool Selection ─────────────────────────────────────── -->
  <div class="card">
    <div class="ct">
      <div class="ct-l">🛠️ <span>TOOLS</span></div>
      <div style="display:flex;gap:5px">
        <button class="btn bx_ bs" onclick="selAll()">Semua</button>
        <button class="btn bx_ bs" onclick="selNone()">None</button>
        <button class="btn bx_ bs" onclick="selPassive()">Passive</button>
      </div>
    </div>
    <div class="g4" id="tgrid">
      <?php foreach ($JS_TOOLS as $k => $v): ?>
      <div class="tc" id="tc-<?=$k?>" onclick="togTool('<?=$k?>')">
        <div class="ti"><?=$v['icon']?></div>
        <div class="tn" style="color:<?=$v['color']?>"><?=$v['label']?></div>
        <div class="td"><?=$v['desc']?></div>
        <div class="ts" id="ts-<?=$k?>"><span style="color:var(--y)">⏳ checking</span></div>
      </div>
      <?php endforeach; ?>
    </div>

    <!-- Live Process Box -->
    <div class="lpb" id="lpb">
      <div class="lpb-spinner" id="lpb-spin"></div>
      <div class="lpb-info">
        <div class="lpb-tool" id="lpb-tool">—</div>
        <div class="lpb-sub" id="lpb-sub">Menunggu...</div>
        <div class="lpb-stats">
          <div class="lpb-stat">Lines: <span class="v" id="lpb-n">0</span></div>
          <div class="lpb-stat">Rate: <span class="v" id="lpb-r">0</span>/s</div>
          <div class="lpb-stat">Elapsed: <span class="v" id="lpb-e">0s</span></div>
          <div class="lpb-stat">Tool: <span class="v" id="lpb-prog">0/0</span></div>
        </div>
      </div>
    </div>

    <!-- Process Monitor Table -->
    <div class="pm" id="pm">
      <div class="pm-title">📋 Process Monitor</div>
      <div id="pm-rows"></div>
    </div>

    <div class="br_">
      <button class="btn bp" id="bgo" onclick="startScan()">▶ &nbsp;Mulai Scan</button>
      <button class="btn bd_ hidden" id="bstop" onclick="stopAll()">■ &nbsp;Stop</button>
      <button class="btn bx_" onclick="resetAll()">🗑 Reset</button>
    </div>
  </div>

  <!-- ── Terminal ───────────────────────────────────────────── -->
  <div class="card">
    <div class="ct">
      <div class="ct-l">💻 <span>TERMINAL</span></div>
      <div style="display:flex;gap:5px">
        <button class="btn bx_ bs" onclick="clearTerm()">Clear</button>
        <button class="btn bx_ bs" onclick="scrollBot()">↓ End</button>
      </div>
    </div>

    <div class="ttbar">
      <div class="dot dr"></div><div class="dot dy"></div><div class="dot dg"></div>
      <span style="margin-left:10px" id="tlbl">Ready — masukkan target dan klik ▶ Mulai Scan</span>
    </div>

    <div class="ttabs" id="ttabs">
      <button class="ttab act" data-t="all" onclick="swTab('all')">📋 All</button>
      <?php foreach ($JS_TOOLS as $k => $v): ?>
      <button class="ttab htab" id="ttab-<?=$k?>" data-t="<?=$k?>" onclick="swTab('<?=$k?>')">
        <?=$v['icon']?> <?=$v['label']?>
      </button>
      <?php endforeach; ?>
    </div>

    <div class="tbd" id="tbd">
      <div class="tp act" id="tp-all">
        <div class="tl ti_">╔══════════════════════════════════════════════╗</div>
        <div class="tl ti_">║  WebRecon Suite v<?=APP_VER?> — Ready                ║</div>
        <div class="tl ti_">╚══════════════════════════════════════════════╝</div>
        <div class="tl tdim"> PHP <?=phpversion()?> | Output: <?=OUTPUT_DIR?></div>
        <span class="cursor"></span>
      </div>
      <?php foreach ($JS_TOOLS as $k => $v): ?>
      <div class="tp hidden" id="tp-<?=$k?>"></div>
      <?php endforeach; ?>
    </div>
  </div>

  <!-- ── Results ───────────────────────────────────────────── -->
  <div id="res-sec" class="hidden mt3">
    <div class="gls"></div>
    <div class="ct mt2" style="color:var(--c)">
      📁 <span id="res-title">HASIL SCAN REAL-TIME</span>
      <div style="margin-left:auto;display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn bx_ bs" onclick="expAllTxt()" title="Download semua tool sebagai .txt terpisah">📄 Export .TXT Semua</button>
        <button class="btn bx_ bs" style="background:rgba(0,212,255,.12);border-color:#00d4ff;color:#00d4ff" onclick="expAllHtml()" title="Download laporan lengkap format .html">🌐 Export .HTML Report</button>
      </div>
    </div>
    <div id="dl-status" style="display:none;padding:8px 16px;font-size:.75rem;color:var(--dim);background:rgba(0,212,255,.06);border-radius:6px;margin-bottom:8px"></div>
    <div id="res-body"></div>
  </div>


  <!-- ── History Panel ─────────────────────────────────────────── -->
  <div id="hist-sec" class="mt3">
    <div class="gls"></div>
    <div class="ct mt2" style="color:var(--c)">
      📋 <span>HISTORY SCAN</span>
      <div style="margin-left:auto;display:flex;gap:8px">
        <button class="btn bx_ bs" onclick="loadHistory()" title="Refresh history">🔄 Refresh</button>
        <button class="btn bx_ bs" style="color:#ef4444;border-color:#ef4444" onclick="clearAllHistory()" title="Hapus semua history">🗑 Hapus Semua</button>
      </div>
    </div>
    <div id="hist-body" style="margin-top:8px">
      <div class="tdim" style="padding:10px 0">Memuat history...</div>
    </div>
  </div>

  <!-- ── Background Scan Badge ─────────────────────────────────── -->
  <div id="bg-badge" style="display:none;position:fixed;bottom:18px;right:18px;z-index:9999;
    background:rgba(16,16,24,.95);border:1px solid rgba(0,212,255,.5);border-radius:10px;
    padding:10px 16px;font-size:.76rem;color:#e2e8f0;box-shadow:0 4px 20px rgba(0,0,0,.5);
    cursor:pointer;max-width:280px" onclick="bgBadgeClick()">
    <div style="display:flex;align-items:center;gap:8px">
      <span style="width:8px;height:8px;background:#22c55e;border-radius:50%;animation:pulse 1.2s ease-in-out infinite;flex-shrink:0"></span>
      <div>
        <div style="font-weight:600;color:#00d4ff">⚡ Scan Berjalan di Background</div>
        <div id="bg-badge-info" style="color:var(--dim);font-size:.7rem;margin-top:2px">-</div>
      </div>
      <button onclick="event.stopPropagation();hideBgBadge()" style="background:none;border:none;color:var(--dim);cursor:pointer;padding:0;margin-left:auto;font-size:.9rem">✕</button>
    </div>
    <div id="bg-badge-tools" style="margin-top:6px;display:flex;flex-wrap:wrap;gap:4px"></div>
  </div>

</div><!-- /w -->

<div class="toast" id="toast"></div>

<script>
// ══════════════════════════════════════════════════════
//  DATA & STATE
// ══════════════════════════════════════════════════════
const T = <?= $TOOLS_JSON ?>;

const S = {
  scanning : false,
  sid      : '',
  queue    : [],
  sel      : new Set(),
  results  : {},
  target   : '',
  stats    : {u:0,s:0,p:0,v:0},
  tSt      : {},   // tool → 'q'|'run'|'ok'|'err'
  tLines   : {},   // tool → count
  tSecs    : {},   // tool → elapsed
  tRate    : {},   // tool → lines/sec
  evSrc    : {},
  elapsed  : 0,
  timerI   : null,
  total    : 0,
  done     : 0,
  avail    : {},   // tool → bool
};

// ══════════════════════════════════════════════════════
//  INIT
// ══════════════════════════════════════════════════════
document.addEventListener('DOMContentLoaded', () => {
  doCheck();
  setInterval(() => {
    document.getElementById('b-time').textContent = new Date().toTimeString().slice(0,8);
  }, 1000);
  document.getElementById('inp').addEventListener('input', validateInp);
  document.getElementById('mode').addEventListener('change', applyMode);
  Object.keys(T).forEach(k => selTool(k, true));
  applyMode();
  loadHistory();  // Load history saat halaman pertama dibuka
});

// ══════════════════════════════════════════════════════
//  SYSTEM CHECK
// ══════════════════════════════════════════════════════
async function doCheck() {
  document.getElementById('chk-body').innerHTML =
    '<div class="tdim">Memeriksa sistem & tools... <span style="display:inline-block;width:10px;height:10px;border:1.5px solid var(--c);border-top-color:transparent;border-radius:50%;animation:spin .5s linear infinite;vertical-align:middle"></span></div>';
  try {
    const r = await fetch('?action=check');
    const d = await r.json();
    const p = d.php, ts = d.tools;

    // Update tool status cards
    let avail = 0;
    for (const [k, ti] of Object.entries(ts)) {
      S.avail[k] = ti.found;
      if (ti.found) avail++;
      const card = document.getElementById('tc-'+k);
      const stat = document.getElementById('ts-'+k);
      if (!ti.found && card) {
        card.classList.add('unav');
        // Auto-deselect tool yang tidak terinstall
        selTool(k, false);
      } else if (card) {
        card.classList.remove('unav');
      }
      if (stat) {
        if (ti.found) {
          const short = ti.path.split('/').pop();
          const note  = ti.note && ti.note !== 'bin' ? ` (${ti.note})` : '';
          stat.innerHTML = `<span class="cg">✓ ${short}${note}</span>`;
        } else {
          const hint = getInstallHint(k);
          stat.innerHTML = `<span class="cr">✗ Not found</span>`;
          if (card) card.title = 'Install: ' + hint;
        }
      }
    }

    // Header badge
    const bHdr = document.getElementById('hdr-r');
    bHdr.querySelectorAll('.tool-bdg').forEach(e => e.remove());
    const sp = document.createElement('span');
    sp.className = 'bdg tool-bdg ' + (avail > 0 ? 'bg' : 'br');
    sp.textContent = avail + '/' + Object.keys(ts).length + ' TOOLS';
    bHdr.insertBefore(sp, bHdr.firstChild);

    // ── Install guide: tampilkan daftar tool yang belum ada
    const missing = Object.entries(ts).filter(([,ti]) => !ti.found);
    const instGuide = document.getElementById('inst-guide');
    const instCmds  = document.getElementById('inst-cmds');
    if (missing.length > 0) {
      instGuide.classList.remove('hidden');
      instCmds.innerHTML = missing.map(([k]) => {
        const hint = getInstallHint(k);
        return `<div style="display:flex;align-items:baseline;gap:10px;padding:3px 0;border-bottom:1px solid rgba(255,61,92,.1)">
          <span style="color:var(--r);min-width:90px;flex-shrink:0">${T[k]?.icon||''} ${T[k]?.label||k}</span>
          <code style="color:var(--y);word-break:break-all;flex:1">${hint}</code>
        </div>`;
      }).join('');
    } else {
      instGuide.classList.add('hidden');
    }

    // ── Nuclei template status ───────────────────────────────────────
    const nt = d.nuclei_tpl || {};
    const ntFound = nt.found === true;

    // If nuclei bin found but templates missing → show warning on nuclei card
    if (ts.nuclei?.found && !ntFound) {
      const card = document.getElementById('tc-nuclei');
      const stat = document.getElementById('ts-nuclei');
      if (stat) stat.innerHTML = `<span style="color:#f59e0b">⚠ Templates missing</span>`;
      if (card) card.style.outline = '1px solid #f59e0b';
    }
    if (ts.nuclei?.found && ntFound) {
      const stat = document.getElementById('ts-nuclei');
      if (stat) {
        const short = ts.nuclei.path.split('/').pop();
        stat.innerHTML = `<span class="cg">✓ ${short}</span> <span style="color:#f59e0b;font-size:.6rem">📁 ${nt.count} tpl</span>`;
      }
    }

    // PHP info table
    let html = '';
    if (!p.fns_ok) {
      html += `<div class="cr bold" style="padding:6px 0;margin-bottom:8px">
        ⛔ PHP memblokir fungsi: ${p.blocked.join(', ')}<br>
        <span class="cd">Edit php.ini → hapus dari disable_functions → restart PHP/Apache</span>
      </div>`;
    }

    // Nuclei template warning box
    if (ts.nuclei?.found && !ntFound) {
      html += `<div style="background:rgba(245,158,11,.08);border:1px solid rgba(245,158,11,.4);border-radius:6px;padding:10px 14px;margin-bottom:10px;font-size:.76rem">
        <b style="color:#f59e0b">⚠ Nuclei Templates Tidak Ditemukan</b><br>
        <span class="cd">Nuclei tidak bisa scan tanpa templates. Jalankan perintah ini:</span><br><br>
        <code style="color:#22c55e;word-break:break-all">nuclei -update-templates</code><br>
        <span class="cd">atau (jika running sebagai www-data):</span><br>
        <code style="color:#22c55e">sudo -u www-data HOME=/root nuclei -update-templates</code><br><br>
        <span class="cd">Script akan otomatis mencari templates di: /root/nuclei-templates, ~/nuclei-templates</span>
      </div>`;
    } else if (ntFound) {
      html += `<div style="background:rgba(34,197,94,.07);border:1px solid rgba(34,197,94,.25);border-radius:6px;padding:8px 14px;margin-bottom:10px;font-size:.75rem">
        <span class="cg">✓ Nuclei Templates</span> <span class="cd">${nt.path}</span>
        <span style="margin-left:8px;color:#f59e0b">${nt.count} entries</span>
      </div>`;
    }

    html += `<table class="it">
      <tr><td>PHP Version</td><td class="${p.ver?'cg':'cr'}">${p.ver}</td></tr>
      <tr><td>Process User</td><td class="cc">${p.php_user || 'unknown'}</td></tr>
      <tr><td>proc_open / exec</td><td class="${p.fns_ok?'cg':'cr'}">${p.fns_ok?'✓ Diizinkan':'✗ DIBLOKIR — '+p.blocked.join(', ')}</td></tr>
      <tr><td>Output Dir</td><td class="${p.dir_ok?'cg':'cr'}">${p.dir_ok?'✓ Writable':'✗ Tidak writable'} <span class="cd">${p.dir}</span></td></tr>
      <tr><td>Recon HOME</td><td class="${p.home_ok?'cg':'cy'}">${p.home_ok?'✓ Writable':'⚠ Belum dibuat (akan dibuat saat scan)'} <span class="cd">${p.home_dir}</span></td></tr>
      <tr><td>Real HOME</td><td class="cd">${p.real_home}</td></tr>
      <tr><td>Nuclei Templates</td><td class="${ntFound?'cg':'cy'}">${ntFound?'✓ '+nt.path:'⚠ Tidak ditemukan — jalankan: nuclei -update-templates'}</td></tr>
      <tr><td>Tools Tersedia</td><td class="${avail>0?'cg':'cr'}">${avail} / ${Object.keys(ts).length}</td></tr>
    </table>`;

    // Per-tool status row
    html += '<div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:10px">';
    for (const [k, ti] of Object.entries(ts)) {
      const extra = (k==='nuclei' && ti.found && !ntFound) ? ' style="outline:1px solid #f59e0b"' : '';
      html += `<span class="bdg ${ti.found?'bg':'br'}"${extra}>${T[k]?.icon||''} ${T[k]?.label||k} ${ti.found?'✓':'✗'}</span>`;
    }
    html += '</div>';

    document.getElementById('chk-body').innerHTML = html;
  } catch(e) {
    document.getElementById('chk-body').innerHTML = `<div class="cr">Gagal: ${e.message}</div>`;
  }
}

// ══════════════════════════════════════════════════════
//  TARGET VALIDATION
// ══════════════════════════════════════════════════════
function validateInp() {
  const raw  = document.getElementById('inp').value.trim();
  const hint = document.getElementById('hint');
  if (!raw) { hint.textContent = ''; return; }
  const dom = raw.replace(/^https?:\/\//i,'').split('/')[0].split(':')[0];
  const ok  = /^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(dom);
  hint.innerHTML = ok
    ? `<span class="cg">✓ Domain valid: ${dom}</span>`
    : `<span class="cr">✗ Format tidak valid. Gunakan: example.com</span>`;
}

// ══════════════════════════════════════════════════════
//  TOOL SELECTION
// ══════════════════════════════════════════════════════
// Install hints (JS side)
const INSTALL_HINTS = {
  subfinder  : 'go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest',
  gau        : 'go install github.com/lc/gau/v2/cmd/gau@latest',
  waybackurls: 'go install github.com/tomnomnom/waybackurls@latest',
  hakrawler  : 'go install github.com/hakluke/hakrawler@latest',
  katana     : 'go install github.com/projectdiscovery/katana/cmd/katana@latest',
  urlfinder  : 'go install github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest',
  nuclei     : 'go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest',
  paramspider: 'sudo pip3 install paramspider  &&  sudo cp $(which paramspider) /usr/local/bin/',
};
function getInstallHint(k) { return INSTALL_HINTS[k] || 'unknown'; }

function togTool(k) {
  if (S.scanning) return;
  // Jangan izinkan pilih tool yang tidak terinstall
  if (!S.avail[k] && !S.sel.has(k)) {
    toast(`${T[k].label} belum terinstall\n${getInstallHint(k)}`, 'r');
    return;
  }
  selTool(k, !S.sel.has(k));
}

function selTool(k, v) {
  // Kalau paksa-pilih tool yang tidak ada, skip (kecuali deselect)
  if (v && S.avail[k] === false) return;
  if (v) S.sel.add(k); else S.sel.delete(k);
  document.getElementById('tc-'+k)?.classList.toggle('sel', v);
}

// selAll hanya pilih tool yang tersedia
function selAll()     { Object.keys(T).forEach(k => { if (S.avail[k] !== false) selTool(k, true); else selTool(k, false); }); }
function selNone()    { Object.keys(T).forEach(k => selTool(k, false)); }
function selPassive() {
  selNone();
  ['subfinder','gau','waybackurls'].forEach(k => { if (S.avail[k] !== false) selTool(k, true); });
}

function applyMode() {
  const m = document.getElementById('mode').value;
  if (m === 'passive') selPassive();
  else if (m === 'active') { selAll(); selTool('nuclei', false); }
  else selAll();
}

// ══════════════════════════════════════════════════════
//  PROCESS MONITOR — build rows
// ══════════════════════════════════════════════════════
function buildPM(tools) {
  const pm = document.getElementById('pm');
  pm.classList.add('show');
  document.getElementById('pm-rows').innerHTML = tools.map(k => `
    <div class="pm-row" id="pmr-${k}">
      <div class="pm-icon">${T[k].icon}</div>
      <div class="pm-name" style="color:${T[k].color}">${T[k].label}</div>
      <div class="pm-bar-wrap"><div class="pm-bar q" id="pmb-${k}" style="width:0%"></div></div>
      <div class="pm-meta" id="pmmeta-${k}">—</div>
      <div class="pm-status"><span class="tag tq" id="pmtag-${k}">queue</span></div>
    </div>`).join('');
}

function pmUpdate(k, st, pct, meta) {
  const bar = document.getElementById('pmb-'+k);
  const tag = document.getElementById('pmtag-'+k);
  const met = document.getElementById('pmmeta-'+k);
  if (!bar) return;
  const cls = {q:'q', run:'run', ok:'ok', err:'err'}[st] || 'q';
  bar.className = 'pm-bar ' + cls;
  bar.style.width = pct + '%';
  if (tag) {
    tag.className = 'tag ' + {q:'tq',run:'tr',ok:'to_',err:'te_'}[st];
    tag.textContent = {q:'queue',run:'running',ok:'done',err:'error'}[st];
  }
  if (met) met.textContent = meta;
}

// ══════════════════════════════════════════════════════
//  LPB (Live Process Box) update
// ══════════════════════════════════════════════════════
function lpbShow(k) {
  const lpb = document.getElementById('lpb');
  lpb.classList.add('show');
  document.getElementById('lpb-tool').textContent = T[k].icon + ' ' + T[k].label;
  document.getElementById('lpb-tool').style.color = T[k].color;
  document.getElementById('lpb-sub').textContent = 'Menginisialisasi...';
}

function lpbUpdate(n, r, secs, done, total) {
  document.getElementById('lpb-n').textContent = fmt(n);
  document.getElementById('lpb-r').textContent = r;
  document.getElementById('lpb-e').textContent = secs + 's';
  document.getElementById('lpb-prog').textContent = done + '/' + total;
  document.getElementById('lpb-sub').textContent =
    secs < 3 ? 'Inisialisasi...' : `Scanning... ${secs}s berjalan`;
}

function lpbHide() {
  document.getElementById('lpb').classList.remove('show');
}

// ══════════════════════════════════════════════════════
//  START SCAN
// ══════════════════════════════════════════════════════
async function startScan() {
  const raw = document.getElementById('inp').value.trim();
  if (!raw) { toast('Masukkan domain target!', 'r'); return; }
  if (S.scanning) { toast('Scan sedang berjalan.', 'c'); return; }

  const tools = [...S.sel].filter(k => S.avail[k] !== false);
  const skipped = [...S.sel].filter(k => S.avail[k] === false);
  if (!tools.length) {
    toast('Tidak ada tool yang terinstall! Install dulu.', 'r');
    return;
  }
  if (skipped.length) {
    tAll('twrn', `⚠ Melewati tool tidak terinstall: ${skipped.map(k=>T[k].label).join(', ')}`);
  }

  // Scan ID
  const d = new Date(), p = n => String(n).padStart(2,'0');
  S.sid    = `${d.getFullYear()}${p(d.getMonth()+1)}${p(d.getDate())}_${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
  S.target = document.getElementById('inp').value.trim().replace(/^https?:\/\//i,'').split('/')[0];

  // Reset state
  S.scanning = true;
  S.queue    = [...tools];
  S.results  = {};
  S.stats    = {u:0,s:0,p:0,v:0};
  S.tSt      = {};
  S.tLines   = {};
  S.tSecs    = {};
  S.tRate    = {};
  S.elapsed  = 0;
  S.total    = tools.length;
  S.done     = 0;
  tools.forEach(k => { S.results[k]=[]; S.tSt[k]='q'; S.tLines[k]=0; });

  // UI
  document.getElementById('bgo').disabled = true;
  document.getElementById('bstop').classList.remove('hidden');
  document.getElementById('res-sec').classList.add('hidden');
  document.getElementById('res-body').innerHTML = '';

  clearTerm();
  showTabs(tools);
  swTab('all');
  buildPM(tools);
  initLiveResults(tools);  // ← LIVE: init result cards per tool
  lpbShow(tools[0]);
  startTimer();
  updStats();

  // Tool cards → reset visual
  tools.forEach(k => {
    const el = document.getElementById('tc-'+k);
    if (el) { el.classList.remove('running','done-ok','done-err'); }
  });

  tAll('ti_', `╔══════════════════════════════════════════════╗`);
  tAll('ti_', `║  SCAN DIMULAI  ID: ${S.sid}`);
  tAll('ti_', `╚══════════════════════════════════════════════╝`);
  tAll('tdim', ` Target : ${raw}`);
  tAll('tdim', ` Tools  : ${tools.join(', ')}`);
  tAll('ti_',  `──────────────────────────────────────────────`);

  // Save scan metadata to server (untuk history & bg tracking)
  fetch('?action=save_meta', {method:'POST',headers:{'Content-Type':'application/json'},
    body: JSON.stringify({sid:S.sid, target:S.target, tools})}).catch(()=>{});

  // Register background tracker
  bgRegister(S.sid);
  BG.pollTimer = setInterval(bgPollStatus, 4000);

  for (const k of tools) {
    if (!S.scanning) break;
    S.tSt[k] = 'run';
    pmUpdate(k, 'run', 2, '▶ Starting...');
    const el = document.getElementById('tc-'+k);
    if (el) { el.classList.remove('done-ok','done-err'); el.classList.add('running'); }
    document.getElementById('tlbl').textContent = `● ${T[k].label} — Running`;
    lpbShow(k);
    await runTool(k, raw);
    const el2 = document.getElementById('tc-'+k);
    if (el2) { el2.classList.remove('running'); el2.classList.add(S.tSt[k]==='ok'?'done-ok':'done-err'); }
  }

  finishScan();
}

// ══════════════════════════════════════════════════════
//  RUN SINGLE TOOL
// ══════════════════════════════════════════════════════
function runTool(tool, rawTarget) {
  return new Promise(resolve => {
    const url = `?action=stream&domain=${encodeURIComponent(rawTarget)}&tool=${tool}&sid=${S.sid}`;
    const es  = new EventSource(url);
    S.evSrc[tool] = es;

    tAll('tcmd', `\n▶ [${T[tool].label}] Memulai pada ${rawTarget}`);
    tTool(tool, 'tcmd', `▶ ${T[tool].label} — ${rawTarget}`);
    pmUpdate(tool, 'run', 5, 'Connecting...');

    let cnt=0, lastSecs=0;

    es.onmessage = ev => {
      let d;
      try { d = JSON.parse(ev.data); } catch { return; }

      switch(d.t) {
        case 'start':
          tTool(tool, 'tcmd', `$ ${d.cmd}`);
          tAll('tdim', `  ↳ ${d.cmd}`);
          pmUpdate(tool, 'run', 8, 'Running...');
          liveSetRunning(tool, d.cmd);  // ← LIVE
          break;

        case 'out':
          cnt++;
          S.results[tool].push(d.l);
          S.tLines[tool] = cnt;
          S.tSecs[tool]  = d.s;

          // Color nuclei output
          tTool(tool, colorLine(tool, d.l), d.l);

          // All tab: baris pertama 5 + setiap 10
          if (cnt <= 5 || cnt % 10 === 0) {
            tAll(colorLine(tool, d.l), `  [${T[tool].label}] ${d.l}`);
          }

          countLine(tool, d.l);
          updStats();
          updTabCnt(tool, cnt);
          liveAppend(tool, d.l);   // ← LIVE: append line to result card

          // PM update setiap 3 detik
          if (d.s !== lastSecs && d.s % 3 === 0) {
            lastSecs = d.s;
            const rate = d.s > 0 ? (cnt/d.s).toFixed(1) : 0;
            pmUpdate(tool, 'run',
              Math.min(10 + Math.floor((cnt/Math.max(cnt,100))*80), 90),
              `${fmt(cnt)} lines · ${rate}/s · ${d.s}s`);
          }
          break;

        case 'tick':
          S.tLines[tool] = d.n;
          S.tSecs[tool]  = d.s;
          S.tRate[tool]  = d.r;
          lpbUpdate(d.n, d.r, d.s, S.done, S.total);
          break;

        case 'err':
          tTool(tool, 'te', `[ERR] ${d.l}`);
          // Hanya tampilkan di All tab jika bukan warning umum
          if (!/provider|uncove|update/i.test(d.l)) {
            tAll('te', `  [${T[tool].label}] ERR: ${d.l}`);
          }
          break;

        case 'warn':
          tTool(tool, 'twrn', `⚠ ${d.l}`);
          // Jangan tampilkan nuclei provider noise di All tab
          if (!/provider|uncove/i.test(d.l)) {
            tAll('twrn', `  [${T[tool].label}] ⚠ ${d.l}`);
          }
          break;

        case 'done': {
          const lines = S.results[tool].length;
          S.tSt[tool]   = d.code === 0 ? 'ok' : 'err';
          S.tLines[tool] = lines;
          S.tSecs[tool]  = d.secs;
          S.done++;

          const st = S.tSt[tool];
          pmUpdate(tool, st, 100,
            `${fmt(lines)} lines · ${d.secs}s · exit:${d.code}`);
          updTabSt(tool, st);

          tTool(tool, 'tok', `✓ Selesai — ${lines} hasil | ${d.secs}s | exit:${d.code}`);
          tAll(st==='ok'?'tok':'te',
            `${st==='ok'?'✓':'✗'} [${T[tool].label}] ${lines} lines · ${d.secs}s`);
          updProg();
          liveSetDone(tool, d.code===0, lines, d.secs);  // ← LIVE

          es.close();
          delete S.evSrc[tool];
          resolve();
          break;
        }

        case 'error':
          S.tSt[tool] = 'err';
          S.done++;
          pmUpdate(tool, 'err', 100, `Error: ${d.msg.split('\n')[0]}`);
          updTabSt(tool, 'err');
          tTool(tool, 'te', `✗ ${d.msg}`);
          tAll('te', `✗ [${T[tool].label}] ${d.msg.split('\n')[0]}`);
          updProg();
          liveSetDone(tool, false, 0, 0);  // ← LIVE
          es.close();
          delete S.evSrc[tool];
          resolve();
          break;
      }
    };

    es.onerror = () => {
      S.tSt[tool] = 'err';
      S.done++;
      pmUpdate(tool, 'err', 100, 'Connection error');
      updTabSt(tool, 'err');
      tTool(tool, 'te', '✗ SSE error — tool mungkin tidak terinstall atau crash.');
      tAll('te', `✗ [${T[tool].label}] SSE error.`);
      updProg();
      liveSetDone(tool, false, 0, 0);  // ← LIVE
      es.close();
      delete S.evSrc[tool];
      resolve();
    };
  });
}

// ══════════════════════════════════════════════════════
//  NUCLEI + LINE COLORING
// ══════════════════════════════════════════════════════
function colorLine(tool, line) {
  if (tool !== 'nuclei') return 'to';
  const l = line.toLowerCase();
  if (l.includes('[critical]')) return 'nc';
  if (l.includes('[high]'))     return 'nh';
  if (l.includes('[medium]'))   return 'nm';
  if (l.includes('[low]'))      return 'nl';
  if (l.includes('[info]'))     return 'ni';
  return 'to';
}

function countLine(tool, line) {
  if (!line) return;
  const l = line.toLowerCase();
  if (tool === 'subfinder') { S.stats.s++; return; }
  if (['gau','waybackurls','hakrawler','katana','urlfinder'].includes(tool)) {
    if (line.startsWith('http')) S.stats.u++;
    return;
  }
  if (tool === 'paramspider') {
    if (line.includes('?') && line.includes('=')) S.stats.p++;
    return;
  }
  if (tool === 'nuclei') {
    if (/\[(critical|high|medium|low|info)\]/i.test(line)) S.stats.v++;
  }
}

// ══════════════════════════════════════════════════════
//  STOP + FINISH
// ══════════════════════════════════════════════════════
function stopAll() {
  S.scanning = false;
  Object.values(S.evSrc).forEach(e => e.close());
  S.evSrc = {};
  tAll('twrn', '\n■ Scan dihentikan oleh user.');
  finishScan();
}

function finishScan() {
  // Stop background polling
  if (BG.pollTimer) { clearInterval(BG.pollTimer); BG.pollTimer = null; }
  hideBgBadge();
  S.scanning = false;
  clearInterval(S.timerI);
  lpbHide();

  document.getElementById('bgo').disabled  = false;
  document.getElementById('bstop').classList.add('hidden');
  document.getElementById('tlbl').textContent = '✓ Scan Selesai';
  document.getElementById('pf').style.width = '100%';
  document.getElementById('ptxt').textContent = `Selesai — ${S.done}/${S.total} tools`;

  tAll('ti_',  '\n╔══════════════════════════════════════════════╗');
  tAll('tok',  '║  SCAN SELESAI                                ║');
  tAll('ti_',  '╚══════════════════════════════════════════════╝');
  tAll('tdim', ` URLs      : ${S.stats.u}`);
  tAll('tdim', ` Subs      : ${S.stats.s}`);
  tAll('tdim', ` Parameters: ${S.stats.p}`);
  tAll('tdim', ` Vulns     : ${S.stats.v}`);

  renderResults();
  toast(`Selesai! ${S.stats.u+S.stats.s} results.`, 'g');
}

// ══════════════════════════════════════════════════════
//  LIVE RESULTS — real-time append per SSE line
// ══════════════════════════════════════════════════════
const LR_MAX_VISIBLE = 500; // max rows shown per tool card

// nuclei severity class
function lrClass(tool, ln) {
  if (tool !== 'nuclei') return '';
  if (/\[critical\]/i.test(ln)) return 'lr-crit';
  if (/\[high\]/i.test(ln))     return 'lr-high';
  if (/\[medium\]/i.test(ln))   return 'lr-med';
  if (/\[low\]/i.test(ln))      return 'lr-low';
  return 'lr-info';
}

// Build one result <li> row
function lrRow(tool, ln, idx) {
  const li  = document.createElement('li');
  li.className = 'lr-li';
  const cls = lrClass(tool, ln);
  const isUrl = ln.startsWith('http');
  const txt = cls
    ? `<span class="lr-txt ${cls}">${esc(ln)}</span>`
    : `<span class="lr-txt">${isUrl
        ? `<a href="${esc(ln)}" target="_blank" rel="noopener">${esc(ln)}</a>`
        : esc(ln)}</span>`;
  li.innerHTML = `<span class="lr-num">${idx}</span>${txt}`;
  return li;
}

// Called at scan START — create a card per selected tool
function initLiveResults(tools) {
  const body = document.getElementById('res-body');
  body.innerHTML = '';
  document.getElementById('res-sec').classList.remove('hidden');

  tools.forEach(tool => {
    const ti  = T[tool];
    const div = document.createElement('div');
    div.className  = 'rc lr-wrap';
    div.id         = 'lrw-' + tool;
    div.innerHTML  = `
      <div class="rh" onclick="togLr('${tool}')">
        <span style="font-size:.95rem">${ti.icon}</span>
        <span class="rt" style="color:${ti.color}">${ti.label}</span>
        <span class="lr-cnt" id="lrc-${tool}">0</span>
        <span class="lr-live-badge" id="lrb-${tool}">⏳ queue</span>
        <div style="margin-left:6px;display:flex;gap:5px">
          <button class="btn bx_ bs" style="font-size:.62rem;padding:2px 7px"
            onclick="event.stopPropagation();dlToolTxt('${tool}')" title=".txt">📄</button>
          <button class="btn bx_ bs" style="font-size:.62rem;padding:2px 7px;color:#00d4ff;border-color:#00d4ff"
            onclick="event.stopPropagation();dlToolHtml('${tool}')" title=".html">🌐</button>
        </div>
        <span class="chev">▾</span>
      </div>
      <div class="lr-body" id="lrbody-${tool}">
        <ul class="lr-ul" id="lrul-${tool}"></ul>
        <div id="lrmore-${tool}" style="display:none;text-align:center;padding:5px;font-size:.62rem;color:var(--dim)"></div>
      </div>`;
    body.appendChild(div);
  });
}

// Called per SSE 'out' event — append line live
function liveAppend(tool, ln) {
  const ul    = document.getElementById('lrul-' + tool);
  const body  = document.getElementById('lrbody-' + tool);
  const cntEl = document.getElementById('lrc-' + tool);
  const wrap  = document.getElementById('lrw-' + tool);
  if (!ul) return;

  const cnt = S.results[tool].length; // already pushed before calling

  // Update count badge
  if (cntEl) cntEl.textContent = cnt;

  // Running state glow
  if (wrap && !wrap.classList.contains('lr-running')) {
    wrap.classList.add('lr-running');
  }

  if (cnt > LR_MAX_VISIBLE) {
    // Show overflow notice instead
    const more = document.getElementById('lrmore-' + tool);
    if (more) {
      more.style.display = 'block';
      more.textContent   = `⋯ ${cnt - LR_MAX_VISIBLE} baris lagi tidak ditampilkan. Download untuk hasil lengkap.`;
    }
    return;
  }

  // Append row
  ul.appendChild(lrRow(tool, ln, cnt));

  // Auto-scroll to bottom if user hasn't scrolled up
  const scrolled = body.scrollTop + body.clientHeight;
  if (scrolled >= body.scrollHeight - 60) {
    body.scrollTop = body.scrollHeight;
  }
}

// Called on 'start' SSE — mark tool as running
function liveSetRunning(tool, cmd) {
  const badge = document.getElementById('lrb-' + tool);
  const wrap  = document.getElementById('lrw-' + tool);
  if (badge) { badge.textContent = '● LIVE'; badge.className = 'lr-live-badge'; }
  if (wrap)  { wrap.classList.remove('lr-err','lr-done'); wrap.classList.add('lr-running'); }
  // Show tiny cmd line at top of body
  const ul = document.getElementById('lrul-' + tool);
  if (ul && cmd) {
    const li = document.createElement('li');
    li.className = 'lr-li';
    li.style.cssText = 'opacity:.45;font-size:.6rem;padding:3px 13px';
    li.innerHTML = `<span class="lr-txt" style="color:var(--dim);font-family:monospace">$ ${esc(cmd)}</span>`;
    ul.appendChild(li);
  }
}

// Called on 'done' or 'error' — finalize badge
function liveSetDone(tool, ok, lines, secs) {
  const badge = document.getElementById('lrb-' + tool);
  const wrap  = document.getElementById('lrw-' + tool);
  const cntEl = document.getElementById('lrc-' + tool);
  if (ok) {
    if (badge) { badge.textContent = `✓ ${lines} hasil · ${secs}s`; badge.className = 'lr-live-badge lr-done-badge'; }
    if (wrap)  { wrap.classList.remove('lr-running','lr-err'); wrap.classList.add('lr-done'); }
  } else {
    if (badge) { badge.textContent = '✗ Error'; badge.className = 'lr-live-badge lr-err-badge'; }
    if (wrap)  { wrap.classList.remove('lr-running','lr-done'); wrap.classList.add('lr-err'); }
  }
  if (cntEl) cntEl.textContent = lines;
}

// Toggle collapse
function togLr(tool) {
  const wrap = document.getElementById('lrw-' + tool);
  if (wrap) wrap.classList.toggle('col');
}

// Legacy: renderResults now just refreshes existing live cards
function renderResults() {
  // Cards are already live — just refresh count badges for accuracy
  for (const [tool, lines] of Object.entries(S.results)) {
    const cntEl = document.getElementById('lrc-' + tool);
    if (cntEl) cntEl.textContent = lines.length;
    if (lines.length > 0) liveSetDone(tool, true, lines.length, S.tSecs[tool]||0);
  }
}

function togRes(el) { el.closest('.rc, .lr-wrap')?.classList.toggle('col'); }

// ══════════════════════════════════════════════════════
//  DOWNLOAD — .TXT & .HTML
// ══════════════════════════════════════════════════════

// ── Helpers ───────────────────────────────────────────
function triggerDownload(blob, filename) {
  const a = Object.assign(document.createElement('a'), {
    href: URL.createObjectURL(blob), download: filename
  });
  a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

function dlStatus(msg, hide=false) {
  const el = document.getElementById('dl-status');
  if (!el) return;
  el.textContent = msg;
  el.style.display = hide ? 'none' : 'block';
}

// ── Per-tool .TXT ─────────────────────────────────────
function dlToolTxt(tool) {
  const lines = S.results[tool];
  if (!lines?.length) { toast('Tidak ada data untuk ' + tool, 'c'); return; }
  const header = [
    '# WebRecon Suite — ' + tool.toUpperCase() + ' Results',
    '# Target  : ' + (S.target || '-'),
    '# Scan ID : ' + (S.sid || '-'),
    '# Date    : ' + new Date().toLocaleString(),
    '# Total   : ' + lines.length + ' results',
    '#' + '─'.repeat(60),
    ''
  ].join('\n');
  triggerDownload(
    new Blob([header + lines.join('\n')], {type:'text/plain;charset=utf-8'}),
    `${S.sid}_${tool}.txt`
  );
  toast(`📄 Downloaded: ${S.sid}_${tool}.txt`, 'g');
}

// ── Per-tool .HTML (single tool) ──────────────────────
function dlToolHtml(tool) {
  const lines = S.results[tool];
  if (!lines?.length) { toast('Tidak ada data untuk ' + tool, 'c'); return; }
  dlStatus('⏳ Membuat HTML untuk ' + tool + '...');
  const payload = {
    target  : S.target || '-',
    scan_id : S.sid,
    tools   : { [tool]: lines }
  };
  fetch('?action=dl_html', {
    method : 'POST',
    headers: {'Content-Type':'application/json'},
    body   : JSON.stringify(payload)
  })
  .then(r => r.json())
  .then(j => {
    if (!j.ok) { toast('Gagal buat HTML: ' + j.msg, 'r'); dlStatus('', true); return; }
    window.location.href = '?action=dl_html_file&f=' + encodeURIComponent(j.file);
    dlStatus('', true);
    toast(`🌐 Downloaded: ${j.file}`, 'g');
  })
  .catch(e => { toast('Error: ' + e.message, 'r'); dlStatus('', true); });
}

// ── Export ALL tools as individual .TXT files ─────────
function expAllTxt() {
  const tools = Object.entries(S.results).filter(([,l]) => l.length > 0);
  if (!tools.length) { toast('Belum ada hasil scan', 'c'); return; }
  tools.forEach(([tool], i) => setTimeout(() => dlToolTxt(tool), i * 400));
  toast(`📄 Downloading ${tools.length} file .txt...`, 'g');
}

// ── Export ALL tools as combined .HTML report ─────────
function expAllHtml() {
  const tools = Object.fromEntries(
    Object.entries(S.results).filter(([,l]) => l.length > 0)
  );
  if (!Object.keys(tools).length) { toast('Belum ada hasil scan', 'c'); return; }
  dlStatus('⏳ Membuat HTML report lengkap...');
  const payload = {
    target  : S.target || '-',
    scan_id : S.sid,
    tools   : tools,
    stats   : S.stats
  };
  fetch('?action=dl_html', {
    method : 'POST',
    headers: {'Content-Type':'application/json'},
    body   : JSON.stringify(payload)
  })
  .then(r => r.json())
  .then(j => {
    if (!j.ok) { toast('Gagal buat HTML: ' + j.msg, 'r'); dlStatus('', true); return; }
    window.location.href = '?action=dl_html_file&f=' + encodeURIComponent(j.file);
    dlStatus(`✅ Report tersimpan: ${j.file} (${(j.bytes/1024).toFixed(1)} KB)`, true);
    setTimeout(() => dlStatus('', true), 4000);
    toast(`🌐 Downloaded: ${j.file}`, 'g');
  })
  .catch(e => { toast('Error: ' + e.message, 'r'); dlStatus('', true); });
}

// legacy compat
function dlTool(t) { dlToolTxt(t); }
function expAll()  { expAllTxt(); }

// ══════════════════════════════════════════════════════
//  TERMINAL
// ══════════════════════════════════════════════════════
function tTool(tool, cls, msg) {
  const p = document.getElementById('tp-'+tool);
  if (!p) return;
  const el = document.createElement('div');
  el.className = 'tl ' + cls;
  el.textContent = msg;
  p.appendChild(el);
  if (p.classList.contains('act')) autoScroll();
}

function tAll(cls, msg) {
  const p = document.getElementById('tp-all');
  if (!p) return;
  const el = document.createElement('div');
  el.className = 'tl ' + cls;
  el.textContent = msg;
  p.appendChild(el);
  if (p.classList.contains('act')) autoScroll();
}

function autoScroll() {
  const b = document.getElementById('tbd');
  if (b.scrollTop + b.clientHeight + 80 >= b.scrollHeight) b.scrollTop = b.scrollHeight;
}

function swTab(tab) {
  document.querySelectorAll('.tp').forEach(p => p.classList.remove('act'));
  document.querySelectorAll('.ttab').forEach(b => b.classList.remove('act'));
  document.getElementById('tp-'+tab)?.classList.add('act');
  document.querySelector(`[data-t="${tab}"]`)?.classList.add('act');
  setTimeout(scrollBot, 30);
}

function showTabs(tools) {
  Object.keys(T).forEach(k => document.getElementById('ttab-'+k)?.classList.add('htab'));
  tools.forEach(k => {
    const t = document.getElementById('ttab-'+k);
    if (!t) return;
    t.classList.remove('htab');
    t.innerHTML = `${T[k].icon} ${T[k].label}
      <span class="tag tq" id="ptag-${k}">queue</span>`;
  });
}

function updTabSt(tool, st) {
  const tag = document.getElementById('ptag-'+tool);
  if (!tag) return;
  const m = {q:'tq queue', run:'tr running', ok:'to_ done', err:'te_ error'};
  tag.className = 'tag ' + (m[st]||'tq');
  tag.textContent = {q:'queue',run:'running',ok:'done',err:'error'}[st]||st;
}

function updTabCnt(tool, n) {
  const t = document.getElementById('ttab-'+tool);
  if (!t) return;
  let c = t.querySelector('.tc-cnt');
  if (!c) { c = document.createElement('span'); c.className='tc-cnt'; t.appendChild(c); }
  c.textContent = fmt(n);
}

function clearTerm() { document.getElementById('tp-all').innerHTML = ''; }
function scrollBot()  { const b=document.getElementById('tbd'); b.scrollTop=b.scrollHeight; }

// ══════════════════════════════════════════════════════
//  STATS + PROGRESS
// ══════════════════════════════════════════════════════
function updStats() {
  document.getElementById('s-u').textContent = fmt(S.stats.u);
  document.getElementById('s-s').textContent = fmt(S.stats.s);
  document.getElementById('s-p').textContent = fmt(S.stats.p);
  document.getElementById('s-v').textContent = fmt(S.stats.v);
}

function updProg() {
  const pct = S.total ? Math.round((S.done/S.total)*100) : 0;
  document.getElementById('pf').style.width = pct+'%';
  document.getElementById('ptxt').textContent = `${S.done}/${S.total} tools (${pct}%)`;
}

function startTimer() {
  clearInterval(S.timerI);
  S.elapsed = 0;
  S.timerI = setInterval(() => {
    S.elapsed++;
    const m = String(Math.floor(S.elapsed/60)).padStart(2,'0');
    const s = String(S.elapsed%60).padStart(2,'0');
    document.getElementById('ptimer').textContent = `${m}:${s}`;
  }, 1000);
}

// ══════════════════════════════════════════════════════
//  RESET
// ══════════════════════════════════════════════════════
function resetAll() {
  if (S.scanning) { toast('Stop scan dulu!','r'); return; }
  S.results={}; S.stats={u:0,s:0,p:0,v:0};
  updStats();
  document.getElementById('pf').style.width='0%';
  document.getElementById('ptxt').textContent='Idle';
  document.getElementById('ptimer').textContent='00:00';
  document.getElementById('tp-all').innerHTML='<div class="tl tdim">Terminal dibersihkan.</div>';
  document.getElementById('res-body').innerHTML='';
  document.getElementById('res-sec').classList.add('hidden');
  document.getElementById('pm').classList.remove('show');
  lpbHide();
  Object.keys(T).forEach(k => {
    const el = document.getElementById('tc-'+k);
    if (el) el.classList.remove('running','done-ok','done-err');
  });
}

// ══════════════════════════════════════════════════════
//  HELPERS
// ══════════════════════════════════════════════════════
function fmt(n) { return n>=1000?(n/1000).toFixed(1)+'k':n; }
function esc(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
                  .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}

let toastT = null;
function toast(msg, type='c') {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = `toast show t${type}_`;
  clearTimeout(toastT);
  toastT = setTimeout(() => el.classList.remove('show'), 4000);
}


// ══════════════════════════════════════════════════════════════
//  HISTORY SCAN
// ══════════════════════════════════════════════════════════════

async function loadHistory() {
  const body = document.getElementById('hist-body');
  if (!body) return;
  body.innerHTML = '<div class="tdim" style="padding:10px 0">⏳ Memuat history...</div>';
  try {
    const r = await fetch('?action=history');
    const d = await r.json();
    if (!d.ok || !d.scans.length) {
      body.innerHTML = '<div class="tdim" style="padding:10px 0">📭 Belum ada history scan.</div>';
      return;
    }
    renderHistoryCards(d.scans);
  } catch(e) {
    body.innerHTML = `<div class="cr" style="padding:8px 0">Gagal memuat history: ${esc(e.message)}</div>`;
  }
}

function renderHistoryCards(scans) {
  const body = document.getElementById('hist-body');
  let html = '';
  for (const sc of scans) {
    const tools = Object.entries(sc.tools || {});
    const toolBadges = tools.map(([k,v]) => {
      const ti = T[k] || {icon:'?', label:k};
      const cls = v.lines===0 ? 'htool zero' : 'htool';
      return `<span class="${cls}" onclick="showHistDetail('${esc(sc.sid)}','${esc(k)}')" title="Lihat hasil ${k}">${ti.icon} ${ti.label} <b>${fmt(v.lines)}</b></span>`;
    }).join('');
    html += `
    <div class="hcard" id="hcard-${esc(sc.sid)}">
      <div class="hcard-head">
        <span class="hcard-tgt">${esc(sc.target || '(target tidak diketahui)')}</span>
        <span class="hcard-sid">${esc(sc.sid)}</span>
        <span class="hcard-ts">${esc(sc.ts)}</span>
      </div>
      <div class="hcard-tools">${toolBadges}</div>
      <div style="font-size:.68rem;color:var(--dim);margin-top:5px">
        📊 Total: <b style="color:#e2e8f0">${fmt(sc.total)}</b> baris
      </div>
      <div class="hcard-acts">
        <button class="btn bx_ bs" style="font-size:.68rem;padding:3px 9px" onclick="reloadScanResult('${esc(sc.sid)}')">📂 Buka Hasil</button>
        <button class="btn bx_ bs" style="font-size:.68rem;padding:3px 9px" onclick="dlHistTxt('${esc(sc.sid)}')">📄 .TXT</button>
        <button class="btn bx_ bs" style="font-size:.68rem;padding:3px 9px;color:#00d4ff;border-color:#00d4ff" onclick="dlHistHtml('${esc(sc.sid)}')">🌐 .HTML</button>
        <button class="btn bx_ bs hcard-del" style="font-size:.68rem;padding:3px 9px" onclick="deleteHistory('${esc(sc.sid)}')">🗑</button>
      </div>
    </div>`;
  }
  body.innerHTML = html;
}

// Show detail overlay for one tool's history result
async function showHistDetail(sid, tool) {
  // Create or reuse overlay
  let ov = document.getElementById('hist-detail');
  if (!ov) {
    ov = document.createElement('div');
    ov.id = 'hist-detail';
    document.body.appendChild(ov);
  }
  const ti = T[tool] || {icon:'?', label:tool, color:'#fff'};
  const fname = `${sid}_${tool}.txt`;
  ov.innerHTML = `<div class="hd-inner">
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:14px">
      <span style="font-size:1.2rem">${ti.icon}</span>
      <span style="font-weight:700;color:${ti.color}">${ti.label}</span>
      <span style="font-size:.72rem;color:var(--dim);font-family:monospace">${esc(sid)}</span>
      <button onclick="document.getElementById('hist-detail').remove()" style="margin-left:auto;background:none;border:1px solid rgba(255,255,255,.2);color:#e2e8f0;padding:4px 12px;border-radius:5px;cursor:pointer">✕ Tutup</button>
    </div>
    <div id="hd-content"><div class="tdim">Memuat...</div></div>
  </div>`;
  ov.style.display = 'block';
  try {
    const r = await fetch(`?action=read_result&f=${encodeURIComponent(fname)}`);
    const d = await r.json();
    if (!d.ok) { document.getElementById('hd-content').innerHTML = `<div class="cr">Gagal: ${esc(d.msg)}</div>`; return; }
    const lines = d.lines.slice(0, 1000);
    const more  = d.count > 1000 ? `<div class="tdim" style="text-align:center;margin-top:8px">⋯ ${fmt(d.count - 1000)} baris lagi. Download untuk hasil lengkap.</div>` : '';
    const rows  = lines.map((ln,i) => {
      const cls = tool==='nuclei' ? 'lr-li ' + nucleiClass(ln) : 'lr-li';
      return `<li class="${cls}"><span class="lr-num">${i+1}</span><span class="lr-txt">${linkify(esc(ln))}</span></li>`;
    }).join('');
    document.getElementById('hd-content').innerHTML =
      `<div style="font-size:.72rem;color:var(--dim);margin-bottom:6px">${fmt(d.count)} baris total</div>
       <ul class="lr-ul" style="max-height:60vh;overflow:auto">${rows}</ul>${more}
       <div style="margin-top:10px;display:flex;gap:8px">
         <button class="btn bx_ bs" style="font-size:.72rem" onclick="dlToolTxtByFile('${esc(fname)}')">📄 Download .TXT</button>
       </div>`;
  } catch(e) {
    document.getElementById('hd-content').innerHTML = `<div class="cr">Error: ${esc(e.message)}</div>`;
  }
}

function nucleiClass(ln) {
  const l = ln.toLowerCase();
  if (l.includes('[critical]')) return 'nc';
  if (l.includes('[high]'))     return 'nh';
  if (l.includes('[medium]'))   return 'nm';
  if (l.includes('[low]'))      return 'nl';
  return '';
}

// Reload a past scan result into the HASIL SCAN section
async function reloadScanResult(sid) {
  try {
    const r = await fetch(`?action=bg_status&sid=${encodeURIComponent(sid)}`);
    const d = await r.json();
    if (!d.ok) { toast('Gagal memuat scan: ' + d.msg, 'r'); return; }

    // Reset S.results from server files
    const tools = Object.keys(d.tools);
    S.results = {};
    S.tSecs   = {};

    for (const tool of tools) {
      const fi = d.tools[tool];
      S.results[tool] = [];
      if (fi.lines > 0) {
        const rr = await fetch(`?action=read_result&f=${encodeURIComponent(fi.file)}`);
        const rd = await rr.json();
        if (rd.ok) S.results[tool] = rd.lines;
      }
    }

    S.target = d.target;
    S.sid    = sid;

    // Show result section
    initLiveResults(tools);
    for (const tool of tools) {
      const ti = d.tools[tool];
      if (ti.lines > 0) {
        liveSetRunning(tool, '(loaded from history)');
        for (const ln of S.results[tool]) liveAppend(tool, ln);
        liveSetDone(tool, true, ti.lines, 0);
      } else {
        liveSetDone(tool, false, 0, 0);
      }
    }
    document.getElementById('res-sec').classList.remove('hidden');
    document.getElementById('res-title').textContent = `HASIL SCAN — ${d.target} (${sid})`;
    toast(`📂 Loaded ${sid}`, 'g');
    // Scroll to results
    document.getElementById('res-sec').scrollIntoView({behavior:'smooth'});
  } catch(e) {
    toast('Error: ' + e.message, 'r');
  }
}

async function deleteHistory(sid) {
  if (!confirm(`Hapus history scan ${sid}?`)) return;
  const r = await fetch('?action=del_history', {method:'POST',
    headers:{'Content-Type':'application/json'}, body: JSON.stringify({sid})});
  const d = await r.json();
  if (d.ok) {
    const card = document.getElementById('hcard-' + sid);
    if (card) card.remove();
    toast(`🗑 ${d.deleted} file dihapus`, 'g');
  } else {
    toast('Gagal hapus: ' + d.msg, 'r');
  }
}

async function clearAllHistory() {
  if (!confirm('Hapus SEMUA history scan? Tindakan ini tidak bisa dibatalkan.')) return;
  const r = await fetch('?action=history');
  const d = await r.json();
  if (!d.ok) return;
  for (const sc of d.scans) await deleteHistory(sc.sid);
  toast('🗑 Semua history dihapus', 'g');
}

// Per-tool txt download for history
function dlHistTxt(sid) {
  // Download semua tool txt untuk sid ini
  fetch(`?action=history`)
    .then(r=>r.json())
    .then(d=>{
      const sc = d.scans.find(s=>s.sid===sid);
      if (!sc) return;
      Object.entries(sc.tools).forEach(([t,v],i)=>{
        if (v.lines>0) {
          setTimeout(()=>{
            const a=document.createElement('a');
            a.href=`?action=dl&f=${encodeURIComponent(v.file)}`;
            a.download=v.file; a.click();
          }, i*500);
        }
      });
    });
}

function dlHistHtml(sid) {
  // Collect lines and call expAllHtml equivalent
  reloadScanResult(sid).then(()=>{ expAllHtml(); });
}

function dlToolTxtByFile(fname) {
  const a = document.createElement('a');
  a.href = `?action=dl&f=${encodeURIComponent(fname)}`;
  a.download = fname; a.click();
}

// ══════════════════════════════════════════════════════════════
//  BACKGROUND MODE — polling & badge
// ══════════════════════════════════════════════════════════════

let BG = {
  sid       : null,
  pollTimer : null,
  hidden    : false,
};

// Called from startScan to register current scan for BG tracking
function bgRegister(sid) {
  BG.sid    = sid;
  BG.hidden = false;
  if (BG.pollTimer) clearInterval(BG.pollTimer);
}

// Show BG badge when page loses focus / user switches tab
function bgShowBadge() {
  const el = document.getElementById('bg-badge');
  if (el && !BG.hidden) el.style.display = 'block';
}

function hideBgBadge() {
  BG.hidden = true;
  const el = document.getElementById('bg-badge');
  if (el) el.style.display = 'none';
}

function bgBadgeClick() {
  hideBgBadge();
  document.getElementById('res-sec')?.scrollIntoView({behavior:'smooth'});
}

async function bgPollStatus() {
  if (!BG.sid) return;
  try {
    const r = await fetch(`?action=bg_status&sid=${encodeURIComponent(BG.sid)}`);
    const d = await r.json();
    if (!d.ok) return;

    const tools = Object.entries(d.tools);
    const total  = tools.length;
    const done   = tools.filter(([,v])=>v.done).length;
    const totalL = tools.reduce((a,[,v])=>a+v.lines,0);

    // Update badge info
    const bi = document.getElementById('bg-badge-info');
    if (bi) bi.textContent = `${d.target} — ${done}/${total} selesai · ${fmt(totalL)} baris`;

    const bt = document.getElementById('bg-badge-tools');
    if (bt) {
      bt.innerHTML = tools.map(([k,v])=>{
        const ti=T[k]||{icon:'?',label:k};
        const col = v.done ? '#22c55e' : '#f59e0b';
        return `<span style="font-size:.65rem;background:rgba(255,255,255,.06);border-radius:3px;padding:1px 6px;color:${col}">${ti.icon} ${ti.label} ${fmt(v.lines)}</span>`;
      }).join('');
    }

    // If all done, stop polling
    if (done === total) {
      clearInterval(BG.pollTimer);
      BG.pollTimer = null;
      const bi2 = document.getElementById('bg-badge-info');
      if (bi2) bi2.textContent = `${d.target} — ✓ Selesai! ${fmt(totalL)} baris`;
      toast('✅ Background scan selesai! ' + fmt(totalL) + ' baris', 'g');
    }
  } catch(e) {}
}

// Page visibility handler — show badge when hidden
document.addEventListener('visibilitychange', () => {
  if (document.hidden && S.scanning && BG.sid) {
    bgShowBadge();
  }
});

// When page regains focus, update badge
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && BG.sid && BG.pollTimer) {
    bgPollStatus();
  }
});

// ══════════════════════════════════════════════════════════════
//  HELPERS
// ══════════════════════════════════════════════════════════════
function esc(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
function linkify(s) {
  return s.replace(/(https?:\/\/[^\s<>"]+)/g, '<a href="$1" target="_blank" rel="noopener" class="rurl-a">$1</a>');
}

</script>
</body>
</html>
