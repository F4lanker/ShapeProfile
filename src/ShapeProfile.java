import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * ShapeProfile: безопасная подготовка данных для генерации GraphQL-моков.
 * Без внешних библиотек, нужен JDK 17+.
 *
 * Структура проекта (Working directory = корень проекта):
 *   samples/   реальные ответы: RouteList.json; рядом по желанию:\n *              RouteList.request.json (тело запроса клиента: query + variables),\n *              RouteList.ui.md (заметки об ограничениях интерфейса)\n *              ответы: agentReceivables.list.json
 *              несколько образцов одного запроса: agentReceivables.list__empty.json
 *              (метка = всё после "__"). Если имя файла не совпало с запросом
 *              в SDL, имя берётся из самого ответа (data -> единственные ключи).
 *   schema/    SDL целиком (*.graphql / *.gql), можно 26k строк
 *   profiles/  результат (создаётся сам): profiles/<имя файла>/for_llm.md и др.
 *   generated/ готовые синтетические моки для проверки на утечки
 *
 * Запуск без аргументов: профилирование.
 * Аргумент "check" [папка]: проверка моков на совпадения с реальными значениями.
 * Флаг --exact-ranges: писать точные min/max чисел (по умолчанию только порядок).
 * Файл style.md в корне (необязательно): стиль вымышленных данных для промпта LLM.
 */
public class ShapeProfile {

    static final String VERSION = "0.3.1";

    static final Path SAMPLES = Path.of("samples");
    static final Path SCHEMA_DIR = Path.of("schema");
    static final Path OUT = Path.of("profiles");
    static final Path GENERATED = Path.of("generated");
    static final Path ALLOWLIST = Path.of("allowlist.txt");
    static final Path STYLE = Path.of("style.md");
    static final int ENUM_CAP = 200;
    static final Pattern WORD = Pattern.compile("[A-Za-z][A-Za-z_]{0,24}");

    static final Pattern RE_EMAIL = Pattern.compile("[^@\\s]+@[^@\\s]+\\.[^@\\s]+");
    static final Pattern RE_PHONE = Pattern.compile("\\+?\\d[\\d\\-\\s()]{9,}\\d");
    static final Map<String, Pattern> FORMATS = new LinkedHashMap<>();
    static {
        FORMATS.put("uuid", Pattern.compile("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$"));
        FORMATS.put("iso-datetime", Pattern.compile("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}"));
        FORMATS.put("iso-date", Pattern.compile("^\\d{4}-\\d{2}-\\d{2}"));
    }
    static final Set<String> PII_TOKENS = new HashSet<>(Arrays.asList(
            "name", "fio", "phone", "tel", "mobile", "email", "mail", "address", "addr", "street",
            "city", "house", "flat", "apartment", "latitude", "longitude", "lat", "lng", "lon",
            "comment", "note", "inn", "kpp", "passport", "token", "login", "card", "contact",
            "surname", "patronymic", "description", "title"));

    public static void main(String[] args) throws Exception {
        System.out.println("ShapeProfile v" + VERSION);
        List<String> a = new ArrayList<>(Arrays.asList(args));
        boolean exact = a.remove("--exact-ranges");
        if (!a.isEmpty() && a.get(0).equals("validate")) {
            System.exit(validate(a.size() > 1 ? a.get(1) : null, a.size() > 2 ? Path.of(a.get(2)) : GENERATED));
        }
        if (!a.isEmpty() && a.get(0).equals("check")) {
            System.exit(check(a.size() > 1 ? Path.of(a.get(1)) : GENERATED));
        }
        profile(exact);
    }

    // ------------------------------------------------------------------ профилирование

    static void profile(boolean exact) throws IOException {
        if (!Files.isDirectory(SAMPLES)) {
            System.out.println("Нет папки samples/ в " + Path.of("").toAbsolutePath()
                                       + "\nПроверьте Working directory в Run Configuration (должен быть корень проекта).");
            return;
        }
        List<Path> all;
        try (Stream<Path> s = Files.list(SAMPLES)) {
            all = s.sorted().toList();
        }
        // <имя>.json: ответ; <имя>.request.json: запрос клиента; <имя>.ui.md: заметки об интерфейсе
        List<Path> files = all.stream().filter(p -> fileName(p).endsWith(".json") && !fileName(p).endsWith(".request.json")).toList();
        Map<String, List<Path>> reqByName = new HashMap<>(), notesByName = new HashMap<>();
        for (Path p : all) {
            if (fileName(p).endsWith(".request.json"))
                reqByName.computeIfAbsent(baseName(p, ".request.json"), k -> new ArrayList<>()).add(p);
            else if (fileName(p).endsWith(".ui.md"))
                notesByName.computeIfAbsent(baseName(p, ".ui.md"), k -> new ArrayList<>()).add(p);
        }
        if (files.isEmpty()) {
            System.out.println("В samples/ нет .json файлов с ответами.");
            return;
        }
        Sdl sdl = Sdl.load(SCHEMA_DIR);
        System.out.println(sdl.loaded
                           ? "SDL: типов " + sdl.defs.size() + ", значений enum " + sdl.enumValues.size()
                           : "SDL не найден в schema/, работаю без enum-значений и фрагмента схемы");

        Map<String, List<Path>> groups = new TreeMap<>();
        for (Path p : files) groups.computeIfAbsent(queryName(p), k -> new ArrayList<>()).add(p);

        // хеши накапливаются: если удалить старый образец, проверка утечек всё равно его помнит
        Set<String> hashes = new TreeSet<>();
        Path hashFile = OUT.resolve("real_hashes.txt");
        if (Files.exists(hashFile)) for (String l : Files.readAllLines(hashFile)) if (!l.isBlank()) hashes.add(l.strip());
        Files.createDirectories(OUT);
        for (Map.Entry<String, List<Path>> g : groups.entrySet()) {
            String name = g.getKey();
            Ctx c = new Ctx(hashes, sdl.enumValues);
            int ok = 0;
            Object firstRoot = null;
            for (Path f : g.getValue()) {
                try {
                    Object parsed = Json.parse(Files.readString(f, StandardCharsets.UTF_8));
                    if (firstRoot == null) firstRoot = parsed;
                    walk(parsed, "", null, false, c);
                    ok++;
                } catch (RuntimeException e) {
                    System.out.println("  пропущен " + f.getFileName() + ": " + e.getMessage());
                }
            }
            if (ok == 0) continue;

            Req req = null;
            for (Path rf : reqByName.getOrDefault(name, List.of())) {
                try {
                    req = Req.parse(Json.parse(Files.readString(rf, StandardCharsets.UTF_8)));
                    if (req != null) break;
                    System.out.println("  " + rf.getFileName() + ": в файле нет поля query, запрос не распознан");
                } catch (RuntimeException e) {
                    System.out.println("  пропущен " + rf.getFileName() + ": " + e.getMessage());
                }
            }
            // значения переменных (ID и т.п.) тоже идут в хеши для проверки утечек
            if (req != null && req.variables != null) {
                walk(req.variables, "", null, false, new Ctx(hashes, sdl.enumValues));
            }
            StringBuilder notes = new StringBuilder();
            for (Path nf : notesByName.getOrDefault(name, List.of())) notes.append(Files.readString(nf, StandardCharsets.UTF_8).strip()).append("\n");

            Map<String, Object> paths = new LinkedHashMap<>();
            for (Map.Entry<String, Stat> e : c.st.entrySet()) {
                paths.put(e.getKey().isEmpty() ? "$" : e.getKey(),
                          entry(e.getKey(), e.getValue(), c.st, sdl.enumValues, exact));
            }
            Map<String, Object> root = new LinkedHashMap<>();
            root.put("query", name);
            root.put("samples", ok);
            root.put("paths", paths);
            String profileJson = toJson(root);

            Path dir = OUT.resolve(name);
            Files.createDirectories(dir);
            Files.writeString(dir.resolve("profile.json"), profileJson, StandardCharsets.UTF_8);

            StringBuilder warn = new StringBuilder();
            String slice = null;
            if (sdl.loaded) {
                // типы, реально пришедшие в __typename, и типы из фрагментов запроса (... on X)
                Set<String> extra = typenameRoots(c.st);
                if (req != null) extra.addAll(onTypes(req.query));
                List<String> candidates = new ArrayList<>();
                if (req != null && req.rootField != null) candidates.add(req.rootField);
                candidates.add(name);
                String auto = autoName(firstRoot);
                if (auto != null) candidates.add(auto);
                for (String cand : new LinkedHashSet<>(candidates)) {
                    StringBuilder w = new StringBuilder();
                    slice = sdl.slice(cand, observedKeys(c.st, cand), extra, w);
                    if (slice != null) {
                        if (!cand.equals(name)) System.out.println("  имя запроса для SDL: " + cand + (req != null && cand.equals(req.rootField) ? " (из запроса клиента)" : " (из ответа)"));
                        warn.setLength(0);
                        break;
                    }
                    if (warn.length() == 0) warn.append(w);
                }
            }
            boolean paging = supportsPaging(req, c.st);
            if (slice != null) Files.writeString(dir.resolve("schema_slice.graphql"), slice, StandardCharsets.UTF_8);
            Files.writeString(dir.resolve("for_llm.md"), prompt(name, slice, profileJson, loadStyle(), requestBlock(req, sdl.enumValues), notes.length() == 0 ? "" : "## Ограничения интерфейса (заметки тестировщика)\n\n" + notes + "\n", paging), StandardCharsets.UTF_8);

            System.out.println("\n> " + name + ": образцов " + ok + ", путей " + paths.size()
                                       + (slice != null ? ", фрагмент SDL " + slice.lines().count() + " строк" : ", фрагмент SDL не получен"));
            if (warn.length() > 0) System.out.println("  SDL: " + warn);
            System.out.println("  постраничность: " + (paging ? "да, в промпт добавлен обязательный сценарий пагинации" : "не обнаружена"));
            if (req == null) System.out.println("  нет запроса клиента: положите samples/" + name + ".request.json (лимиты и параметры страницы попадут в промпт)");
            if (notes.length() == 0) System.out.println("  заметок об интерфейсе нет (необязательно): samples/" + name + ".ui.md");
            List<String> pii = new ArrayList<>();
            for (Map.Entry<String, Object> e : paths.entrySet()) {
                Map<?, ?> d = (Map<?, ?>) e.getValue();
                if (d.containsKey("pii_suspect")) pii.add(e.getKey() + "  " + d.get("pii_suspect"));
            }
            if (!pii.isEmpty()) {
                System.out.println("  Подозрение на PII (" + pii.size() + "), проверьте в profile.json перед отправкой в облако:");
                pii.forEach(x -> System.out.println("    " + x));
            }
            System.out.println("  -> " + dir.resolve("for_llm.md"));
        }
        Files.writeString(OUT.resolve("real_hashes.txt"), String.join("\n", hashes), StandardCharsets.UTF_8);
        System.out.println("\nХеши реальных значений: " + OUT.resolve("real_hashes.txt")
                                   + " (только локально, никому не отправлять)");
    }

    /** Имя запроса из самого ответа: data -> пока в объекте ровно один ключ. */
    static String autoName(Object root) {
        if (!(root instanceof Map<?, ?> m) || !(m.get("data") instanceof Map)) return null;
        List<String> parts = new ArrayList<>();
        Object cur = m.get("data");
        while (cur instanceof Map<?, ?> mm && mm.size() == 1) {
            String k = String.valueOf(mm.keySet().iterator().next());
            parts.add(k);
            cur = mm.get(k);
        }
        return parts.isEmpty() ? null : String.join(".", parts);
    }

    /** Поля, реально пришедшие в ответе сразу под результатом запроса. */
    static Set<String> observedKeys(Map<String, Stat> st, String name) {
        String p = "data." + name;
        if (st.containsKey(p + "[]")) p = p + "[]";
        Set<String> keys = new LinkedHashSet<>();
        for (String path : st.keySet()) {
            if (!path.startsWith(p + ".")) continue;
            String rest = path.substring(p.length() + 1);
            int cut = rest.length();
            for (char ch : new char[]{'.', '['}) { int i = rest.indexOf(ch); if (i >= 0) cut = Math.min(cut, i); }
            keys.add(rest.substring(0, cut));
        }
        return keys;
    }

    static String fileName(Path p) { return p.getFileName().toString(); }

    static String baseName(Path p, String suffix) {
        String n = fileName(p);
        n = n.substring(0, n.length() - suffix.length());
        int i = n.indexOf("__");
        return i > 0 ? n.substring(0, i) : n;
    }

    /** Запрос клиента: тело POST {operationName, variables, query}. */
    static final class Req {
        static final Pattern OP = Pattern.compile(
                "\\b(query|mutation|subscription)\\s+(\\w+)?\\s*(\\((?:[^()]|\\([^()]*\\))*\\))?\\s*\\{\\s*(?:(\\w+)\\s*:\\s*)?(\\w+)");
        String operationName, query, rootField;
        Object variables;

        static Req parse(Object o) {
            if (o instanceof List<?> l && !l.isEmpty()) o = l.get(0);
            if (!(o instanceof Map<?, ?> m) || !(m.get("query") instanceof String q)) return null;
            Req r = new Req();
            r.query = q;
            r.variables = m.get("variables");
            r.operationName = m.get("operationName") instanceof String s ? s : null;
            Matcher mt = OP.matcher(q);
            if (mt.find()) {
                r.rootField = mt.group(5);
                if (r.operationName == null) r.operationName = mt.group(2);
            }
            return r;
        }
    }

    static final Set<String> PAGING_KEYS = new HashSet<>(Arrays.asList(
            "limit", "page", "offset", "first", "last", "size", "count", "take", "skip", "pagesize", "perpage", "pagenumber"));

    /** Форма переменных: значения скрыты, кроме параметров пагинации, булевых и enum из SDL. */
    static Object varShape(Object v, String key, Set<String> enums) {
        if (v == null || v instanceof Boolean) return v;
        if (v instanceof Json.Num n) {
            return PAGING_KEYS.contains(key.toLowerCase()) ? numOut(Double.parseDouble(n.raw())) : (n.isInt() ? "<int>" : "<float>");
        }
        if (v instanceof String s) return enums.contains(s) ? s : "<string>";
        if (v instanceof List<?> l) {
            List<Object> out = new ArrayList<>();
            out.add("длина " + l.size());
            if (!l.isEmpty()) out.add(varShape(l.get(0), key, enums));
            return out;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
            out.put(String.valueOf(e.getKey()), varShape(e.getValue(), String.valueOf(e.getKey()), enums));
        }
        return out;
    }

    static final String PAGING_BLOCK = """

            ## Пагинация (обязательный сценарий)

            Запрос поддерживает постраничную загрузку. Включи сценарий пагинации из НЕСКОЛЬКИХ файлов, по одному на страницу:
            - минимум 3 страницы: две полные (ровно limit элементов, hasMore=true) и последняя неполная (hasMore=false);
            - total, page и hasMore согласованы с номером страницы и limit из запроса; id элементов не повторяются между страницами;
            - если limit большой (больше 20), элементы страниц не выписывай поштучно: опиши один шаблонный элемент
              и правила уникальности id, объём будет сгенерирован скриптом.
            Отдельными сценариями обязательны пустой список и «ровно limit» (hasMore=false).

            """;

    static boolean hasPagingKey(Object v) {
        if (v instanceof Map<?, ?> m) {
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (PAGING_KEYS.contains(String.valueOf(e.getKey()).toLowerCase()) || hasPagingKey(e.getValue())) return true;
            }
        } else if (v instanceof List<?> l) {
            for (Object o : l) if (hasPagingKey(o)) return true;
        }
        return false;
    }

    /** Постраничность: в переменных запроса есть limit/page/offset..., либо в ответе hasMore/nextCursor или total+limit. */
    static boolean supportsPaging(Req req, Map<String, Stat> st) {
        if (req != null && req.variables != null && hasPagingKey(req.variables)) return true;
        Set<String> last = new HashSet<>();
        for (String p : st.keySet()) {
            String q = p.replaceAll("(\\[\\])+$", "");
            last.add(q.substring(q.lastIndexOf('.') + 1).toLowerCase());
        }
        return last.contains("hasmore") || last.contains("hasnextpage") || last.contains("nextcursor")
                || last.contains("endcursor") || (last.contains("total") && last.contains("limit"));
    }

    static Set<String> typenameRoots(Map<String, Stat> st) {
        Set<String> out = new LinkedHashSet<>();
        for (Map.Entry<String, Stat> e : st.entrySet()) if (e.getKey().endsWith("__typename")) out.addAll(e.getValue().vals);
        return out;
    }

    static Set<String> onTypes(String query) {
        Set<String> out = new LinkedHashSet<>();
        Matcher m = Pattern.compile("\\bon\\s+([A-Za-z_]\\w*)").matcher(query);
        while (m.find()) out.add(m.group(1));
        return out;
    }

    static String requestBlock(Req req, Set<String> enums) {
        if (req == null) {
            return "## Запрос клиента\n\nЗапрос клиента не приложен: лимиты, страница и сортировка неизвестны, не придумывай их.\n\n";
        }
        StringBuilder b = new StringBuilder("## Запрос клиента\n\nОперация: `")
                .append(req.operationName == null ? "?" : req.operationName).append('`');
        if (req.rootField != null) b.append(", корневое поле `").append(req.rootField).append('`');
        b.append("\n\nПеременные (значения скрыты, кроме параметров пагинации, булевых и enum):\n\n```json\n")
         .append(toJson(varShape(req.variables, "", enums))).append("```\n\nТекст запроса:\n\n```graphql\n")
         .append(req.query.strip()).append("\n```\n\n")
         .append("Ответ сервера соответствует этому запросу: размер списка не больше `limit`, а `page`/`limit`/сортировка ")
         .append("в ответе согласованы с переменными.\n\n");
        return b.toString();
    }

    static String queryName(Path p) {
        String n = p.getFileName().toString();
        n = n.substring(0, n.length() - ".json".length());
        int i = n.indexOf("__");
        return i > 0 ? n.substring(0, i) : n;
    }

    static final class Stat {
        int n;
        String parent;
        final Map<String, Integer> types = new TreeMap<>();
        int sMin = Integer.MAX_VALUE, sMax = -1, aMin = Integer.MAX_VALUE, aMax = -1, maxDec;
        boolean hasNum, overflow, piiVal;
        double nMin = Double.POSITIVE_INFINITY, nMax = Double.NEGATIVE_INFINITY;
        final Map<String, Integer> masks = new HashMap<>();
        final Map<String, Integer> fmts = new HashMap<>();
        final Set<String> vals = new HashSet<>();
    }

    static final class Ctx {
        final Map<String, Stat> st = new LinkedHashMap<>();
        final Set<String> hashes, enums;
        Ctx(Set<String> hashes, Set<String> enums) { this.hashes = hashes; this.enums = enums; }
    }

    static void walk(Object node, String path, String parent, boolean noHash, Ctx c) {
        Stat s = c.st.computeIfAbsent(path, k -> new Stat());
        s.n++;
        s.parent = parent;
        if (node == null) {
            s.types.merge("null", 1, Integer::sum);
        } else if (node instanceof Boolean) {
            s.types.merge("boolean", 1, Integer::sum);
        } else if (node instanceof Json.Num num) {
            double d = Double.parseDouble(num.raw());
            s.hasNum = true;
            s.nMin = Math.min(s.nMin, d);
            s.nMax = Math.max(s.nMax, d);
            if (num.isInt()) {
                s.types.merge("int", 1, Integer::sum);
                String digits = num.raw().replace("-", "");
                if (!noHash && digits.length() >= 6) c.hashes.add(sha(digits));
            } else {
                s.types.merge("float", 1, Integer::sum);
                int dot = num.raw().indexOf('.');
                if (dot >= 0) s.maxDec = Math.max(s.maxDec, num.raw().substring(dot + 1).split("[eE]")[0].length());
            }
        } else if (node instanceof String str) {
            s.types.merge("string", 1, Integer::sum);
            s.sMin = Math.min(s.sMin, str.length());
            s.sMax = Math.max(s.sMax, str.length());
            s.masks.merge(mask(str), 1, Integer::sum);
            s.fmts.merge(formatOf(str), 1, Integer::sum);
            if (RE_EMAIL.matcher(str).find() || looksPhone(str)) s.piiVal = true;
            if (s.vals.size() < ENUM_CAP) s.vals.add(str);
            else if (!s.vals.contains(str)) s.overflow = true;
            if (!noHash && str.length() >= 3 && !c.enums.contains(str) && !isDictWord(str, path)) c.hashes.add(sha(str));
        } else if (node instanceof List<?> l) {
            s.types.merge("array", 1, Integer::sum);
            s.aMin = Math.min(s.aMin, l.size());
            s.aMax = Math.max(s.aMax, l.size());
            for (Object it : l) walk(it, path + "[]", path, noHash, c);
        } else if (node instanceof Map<?, ?> m) {
            s.types.merge("object", 1, Integer::sum);
            for (Map.Entry<?, ?> e : m.entrySet()) {
                String k = String.valueOf(e.getKey());
                walk(e.getValue(), path.isEmpty() ? k : path + "." + k, path, k.equals("__typename"), c);
            }
        }
    }

    /** Однословные латинские значения вне ПДн-полей (priority, asc, RUB) это словарные константы, а не данные: в хеши не идут. */
    static boolean isDictWord(String str, String path) {
        if (!WORD.matcher(str).matches()) return false;
        String last = path.replaceAll("(\\[\\])+$", "");
        last = last.substring(last.lastIndexOf('.') + 1);
        return Collections.disjoint(keyTokens(last), PII_TOKENS);
    }

    static String formatOf(String s) {
        for (Map.Entry<String, Pattern> e : FORMATS.entrySet()) if (e.getValue().matcher(s).find()) return e.getKey();
        return "-";
    }

    static boolean looksPhone(String s) {
        if (!formatOf(s).equals("-")) return false;
        String t = s.strip();
        // чисто цифровая строка: ИНН, номера договоров и т.п. Телефон только если 11 цифр на 7/8 (79001234567)
        if (t.matches("\\d+") && !(t.length() == 11 && (t.charAt(0) == '7' || t.charAt(0) == '8'))) return false;
        Matcher m = RE_PHONE.matcher(s);
        while (m.find()) {
            String digits = m.group().replaceAll("\\D", "");
            // заведомо вымышленные номера (+7 000 000-00-01 и т.п.) не считаем подозрительными
            if (digits.length() >= 10 && !digits.contains("000000")) return true;
        }
        return false;
    }

    /** Маска формата: d цифра, a/A латиница, я/Я кириллица, a+ несколько букв подряд. */
    static String mask(String s) {
        if (s.length() > 40) return "<long>";
        StringBuilder o = new StringBuilder();
        for (char ch : s.toCharArray()) {
            if (Character.isDigit(ch)) o.append('d');
            else if (ch >= 'a' && ch <= 'z') o.append('a');
            else if (ch >= 'A' && ch <= 'Z') o.append('A');
            else if ((ch >= '\u0430' && ch <= '\u044f') || ch == '\u0451') o.append('\u044f');
            else if ((ch >= '\u0410' && ch <= '\u042f') || ch == '\u0401') o.append('\u042f');
            else if (Character.isLetter(ch)) o.append('x');
            else o.append(ch);
        }
        return o.toString().replaceAll("\u044f{2,}", "\u044f+").replaceAll("a{2,}", "a+");
    }

    static Set<String> keyTokens(String key) {
        Set<String> out = new HashSet<>();
        Matcher m = Pattern.compile("[A-Z]?[a-z]+|[A-Z]+(?![a-z])").matcher(key);
        while (m.find()) out.add(m.group().toLowerCase());
        return out;
    }

    static Map<String, Object> entry(String path, Stat s, Map<String, Stat> st, Set<String> enums, boolean exact) {
        Map<String, Object> d = new LinkedHashMap<>();
        List<String> kinds = new ArrayList<>();
        for (String t : s.types.keySet()) if (!t.equals("null")) kinds.add(t);
        if (kinds.contains("int") && kinds.contains("float")) {
            kinds.remove("int");
            kinds.remove("float");
            kinds.add("number");
        }
        d.put("type", kinds.isEmpty() ? "null" : kinds.size() == 1 ? kinds.get(0) : kinds);
        d.put("nullable", s.types.containsKey("null"));
        if (s.parent != null && st.containsKey(s.parent)) {
            int parentObjs = st.get(s.parent).types.getOrDefault("object", 0);
            if (parentObjs > 0 && s.n < parentObjs) d.put("optional", true); // ключ бывает не всегда
        }
        d.put("seen", s.n);

        if (s.types.containsKey("string")) {
            d.put("len", List.of(s.sMin, s.sMax));
            if (s.fmts.size() == 1 && !s.fmts.containsKey("-")) {
                d.put("format", s.fmts.keySet().iterator().next()); // uuid / iso-date: маски не нужны
            } else {
                List<Object> pats = new ArrayList<>();
                s.masks.entrySet().stream()
                       .sorted((x, y) -> y.getValue().equals(x.getValue())
                                         ? x.getKey().compareTo(y.getKey()) : y.getValue() - x.getValue())
                       .limit(3).forEach(e -> pats.add(List.of(e.getKey(), e.getValue())));
                d.put("patterns", pats);
            }

            String last = path.replaceAll("(\\[\\])+$", "");
            last = last.substring(last.lastIndexOf('.') + 1);
            List<String> reasons = new ArrayList<>();
            if (!Collections.disjoint(keyTokens(last), PII_TOKENS)) reasons.add("key-name");
            if (s.piiVal) reasons.add("value-looks-like-phone-or-email");
            if (s.sMax >= 80) reasons.add("long-free-text");
            if (!reasons.isEmpty()) d.put("pii_suspect", reasons);

            if (s.overflow) {
                d.put("distinct", ">" + ENUM_CAP);
            } else {
                d.put("distinct", s.vals.size());
                if (!s.vals.isEmpty() && s.vals.size() <= 50
                        && (last.equals("__typename") || enums.containsAll(s.vals))) {
                    d.put("values", new TreeSet<>(s.vals).stream().toList());
                }
            }
        }
        if (s.hasNum) {
            if (exact) {
                d.put("range", List.of(numOut(s.nMin), numOut(s.nMax)));
            } else {
                long hi = (long) Math.max(Math.abs(s.nMin), Math.abs(s.nMax));
                d.put("digits", Long.toString(hi).length());
                d.put("negative_seen", s.nMin < 0);
                d.put("zero_seen", s.nMin <= 0 && s.nMax >= 0);
            }
            if (s.maxDec > 0) d.put("max_decimals", s.maxDec);
        }
        if (s.types.containsKey("array")) {
            d.put("array_len", List.of(s.aMin, s.aMax));
            d.put("empty_seen", s.aMin == 0);
        }
        return d;
    }

    static Object numOut(double v) {
        return v == Math.rint(v) && Math.abs(v) < 1e15 ? (Object) (long) v : (Object) v;
    }

    static String sha(String v) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------ промпт для LLM

    static String prompt(String name, String slice, String profileJson, String style, String requestBlock, String uiBlock, boolean paging) {
        String head = """
                # Задача

                Ты помогаешь мобильному тестировщику интернет-магазина подготовить моки GraphQL-ответов для Proxyman.
                Реальных данных у тебя нет и быть не должно: ниже схема, «профиль формы» ответов реального сервера,
                запрос клиента и (если есть) заметки об ограничениях интерфейса.

                Запрос: `{NAME}`

                ## Что нужно сейчас (шаг 1)

                Составь КОМПАКТНЫЙ каталог тестовых сценариев: от 12 до 20 штук, не больше.

                Сценарий №1 всегда «Эталон для скриншота»: самый наглядный мок, по скриншоту экрана с ним я покажу тебе,
                какое поле где и в каком формате отображается. Требования к нему:
                - в каждом списке 3 элемента, все поля заполнены (кроме полей с неизвестным типом, см. «Приоритеты источников»);
                - каждое число и каждая сумма уникальны в пределах ответа (1111, 2222, 3333...), чтобы по экрану было видно,
                  из какого поля взято значение; суммы по уровням в этом сценарии можно не сводить, если это мешает различимости;
                - текстовые значения короткие и содержат роль поля («Агент-1», «Склад-2»); без длинных строк, юникода и эмодзи.
                Остальные сценарии проектируются так, как будто скриншот уже есть и учтены его выводы.

                Правила:
                1. Один сценарий = один полный ответ сервера, в котором скомбинировано несколько независимых условий.
                   Разные элементы списка проверяют разные крайности (например: элемент 1 все nullable-поля null,
                   элемент 2 длинные строки, элемент 3 юникод, элемент 4 нулевые суммы). Не делай отдельный сценарий
                   на каждое поле, число или enum.
                2. Значения каждого enum из профиля (`values`) покрой в одном-двух сценариях, раздав по элементам списка.
                   Значения, которых нет в профиле, не выдумывай: если нужны, перечисли их в «Допущениях».
                3. Значения должны быть правдоподобными: такими, что сервер реально может вернуть. Экстремальные значения
                   (Int32 max и т.п.) допустимы только в одном отдельном сценарии «экстремальные значения».
                4. Параметры запроса (limit, page, сортировка) бери из раздела «Запрос клиента». Размер списка не больше limit,
                   `page` в ответе согласован с запросом. Если запроса нет, не придумывай лимиты.
                5. Сервер считается исправным: ответ всегда соответствует схеме и внутренне согласован
                   (`total`, `hasMore` и `page` согласованы со списком и limit; суммы по уровням сходятся;
                   флаги, статусы и даты не противоречат друг другу). Не делай сценариев с противоречивыми данными
                   и не сравнивай схему с профилем. Крайние значения допустимы, если схема их разрешает
                   (null в nullable-полях, пустые списки, нули).
                6. Если приложены заметки об интерфейсе, самые длинные и «узкие» поля стрессуй именно там, где указано.

                Обязательные группы (в сумме не больше 20 сценариев; страницы пагинации считаются одним сценарием):
                - заполнение полей: минимальный, типовой и максимальный набор заполненных полей;
                - пустые состояния и null верхнего уровня;
                - nullable-поля и отсутствующие optional-ключи;
                - длинные строки, юникод и эмодзи, пробелы по краям, многострочный текст;
                - суммы и числа: нули, границы, округление копеек, итоги по уровням сходятся;
                - enum: все значения из профиля;
                - сочетания флагов и статусов, если они есть в ответе (допустимые схемой, влияющие на состояние экрана);
                - пагинация, если запрос её поддерживает (см. ниже);
                - частичный ответ с `errors`;
                - один сценарий с экстремальными значениями.
                {PAGING}
                Формат ответа: ОДНА таблица, колонки: №, Файл, Сценарий, Что проверяет, Как наполнить, Результат (пусто).
                Лимиты ячеек: Сценарий до 6 слов; Что проверяет до 12 слов; Как наполнить до 30 слов, только отличия
                от типового ответа, по элементам списка. Конкретные id, даты и суммы указывай, только если они важны
                для сценария. Без пояснений и примечаний под таблицей, кроме строки «Допущения:» (до 3 пунктов), если
                без допущения не обойтись.
                Имя файла: `NN_короткое_имя.json` (латиница, snake_case). Если сценарий состоит из нескольких файлов
                (страницы пагинации), опиши каждый файл отдельной строкой: 14a, 14b, 14c.
                Не пиши сами моки. Дождись, пока я подтвержу каталог.

                ## Порядок работы дальше

                1. Я подтверждаю каталог. 2. Ты пишешь ТОЛЬКО мок №1. 3. Я присылаю скриншот экрана с ним (данные на нём
                вымышленные). 4. По скриншоту ты кратко (до 15 строк) фиксируешь: какое поле где показывается, форматы,
                обрезка, что не видно на экране. 5. Остальные моки пишешь по одному, с учётом этих выводов.

                ## Приоритеты источников

                Основные источники: запрос клиента и профиль. Схема (если приложена) вспомогательная и может быть неполной:
                если поле запрошено в запросе (в том числе во фрагментах и через интерфейс) и есть в профиле, ВКЛЮЧАЙ его,
                даже если в схеме его нет. Поле из профиля с `nullable: false` и без `optional` должно быть в каждом объекте
                соответствующего типа (null допустим только в сценариях про nullable).

                Поля с неизвестным типом: если в профиле тип поля `null` (в образцах всегда null) или массив всегда пуст
                (`empty_seen`, `array_len: [0, 0]`), состав и тип значения неизвестны. Во всех сценариях оставляй `null` и `[]`.
                Единственное исключение: сценарий «максимальный набор полей», там можно подставить правдоподобное значение
                (строку для текстового поля, один элемент массива по аналогии с соседними объектами), но каждое такое поле
                перечисли в «Допущениях».

                ## Как читать профиль

                `patterns` описывают формат значений (`d` цифра, `a`/`A` латиница, `я`/`Я` кириллица, `a+` несколько букв подряд);
                `digits` порядок величины числа; `optional` ключ бывает не во всех ответах; `nullable` значение бывает null;
                `pii_suspect` поле с персональными данными, в моках только вымышленные значения.

                """.replace("{NAME}", name).replace("{PAGING}", paging ? PAGING_BLOCK : "");
        String sdlPart = slice == null
                         ? "## Схема\n\nSDL не используется: опирайся на запрос и профиль. Значения enum известны только из `values` профиля.\n\n"
                         : "## Схема (только типы, относящиеся к запросу)\n\n```graphql\n" + slice + "```\n\n";
        return head + requestBlock + uiBlock + "## Стиль вымышленных данных\n\n" + style.strip() + "\n\n"
                + sdlPart + "## Профиль формы\n\n```json\n" + profileJson + "```\n";
    }

    static final String DEFAULT_STYLE = """
            - Все ФИО, названия компаний, адреса, телефоны, email, номера договоров и счетов вымышленные
              и сразу узнаются как тестовые.
            - Фамилии: русскоязычные, образованы от слов «тест», «образец», «макет», «пример», «стенд»
              с обычными окончаниями (-ов, -ева, -ин, -ова), например Тестов, Образцова, Макетин.
              Реальные фамилии известных людей не использовать.
            - Имена и отчества: обычные распространённые русские, только в сочетании с вымышленной фамилией.
            - Компании: вымышленные («Тестторг», «Макетстрой», «Образцовая лавка») плюс форма собственности (ООО, ИП).
            - Города и улицы вымышленные (Вымышленск, Тестоград, ул. Тестовая). Реальные адреса запрещены.
            - Телефоны только из вымышленного диапазона вида +7 000 000-00-NN. Email только на example.com / example.org.
            - ID, GUID, номера документов синтетические, в формате из профиля (`patterns`, `format`),
              без значений из реальных образцов.
            """;

    /** style.md в корне проекта (необязательный) заменяет стиль по умолчанию. */
    static String loadStyle() {
        try {
            if (Files.exists(STYLE)) return Files.readString(STYLE, StandardCharsets.UTF_8);
        } catch (IOException ignored) { }
        return DEFAULT_STYLE;
    }

    // ------------------------------------------------------------------ валидация моков по профилю

    static int validate(String profileName, Path dir) throws IOException {
        if (!Files.isDirectory(OUT)) { System.out.println("Нет папки " + OUT + ": сначала запустите профилирование."); return 2; }
        if (profileName == null) {
            List<String> names;
            try (Stream<Path> s = Files.list(OUT)) {
                names = s.filter(x -> Files.exists(x.resolve("profile.json"))).map(ShapeProfile::fileName).sorted().toList();
            }
            if (names.size() != 1) {
                System.out.println("Укажите имя профиля: validate <имя> [папка]. Доступны: " + names);
                return 2;
            }
            profileName = names.get(0);
        }
        Path pf = OUT.resolve(profileName).resolve("profile.json");
        if (!Files.exists(pf)) { System.out.println("Нет " + pf); return 2; }
        if (!Files.isDirectory(dir)) { System.out.println("Нет папки " + dir + " с моками."); return 2; }

        @SuppressWarnings("unchecked")
        Map<String, Object> prof = (Map<String, Object>) ((Map<String, Object>) Json.parse(Files.readString(pf, StandardCharsets.UTF_8))).get("paths");
        Set<String> enums = Sdl.load(SCHEMA_DIR).enumValues;
        System.out.println("Профиль: " + profileName + ", папка: " + dir);

        List<Path> files;
        try (Stream<Path> s = Files.walk(dir)) {
            files = s.filter(x -> x.toString().endsWith(".json")).sorted().toList();
        }
        int errorFiles = 0;
        for (Path f : files) {
            Ctx c = new Ctx(new HashSet<>(), enums);
            try {
                walk(Json.parse(Files.readString(f, StandardCharsets.UTF_8)), "", null, true, c);
            } catch (RuntimeException e) {
                System.out.println("\n" + fileName(f) + "\n  ОШИБКА  невалидный JSON: " + e.getMessage());
                errorFiles++;
                continue;
            }
            List<String> errors = new ArrayList<>(), warns = new ArrayList<>();
            for (Map.Entry<String, Stat> e : c.st.entrySet()) {
                String key = e.getKey().isEmpty() ? "$" : e.getKey();
                Stat s = e.getValue();
                if (!(prof.get(key) instanceof Map<?, ?> d)) {
                    if (key.equals("errors") || key.startsWith("errors[") || key.startsWith("errors.")) continue; // стандартный конверт GraphQL
                    String unk = unknownArray(prof, key);
                    if (unk != null) warns.add("ДОПУЩЕНИЕ   " + unk + "  (в образцах всегда пуст, состав элементов неизвестен; в моке заполнен)");
                    else warns.add("ЛИШНЕЕ      " + key + "  (в реальных образцах такого поля не было)");
                    continue;
                }
                Object tv = d.get("type");
                List<String> expected = tv instanceof List<?> tl ? tl.stream().map(String::valueOf).toList() : List.of(String.valueOf(tv));
                for (String kind : s.types.keySet()) {
                    if (kind.equals("null")) {
                        if (!Boolean.TRUE.equals(d.get("nullable")) && !key.equals("data")) warns.add("NULL         " + key + "  (в реальных образцах не был null; допустимо, если схема разрешает)");
                        continue;
                    }
                    boolean ok = expected.contains(kind) || (expected.contains("number") && (kind.equals("int") || kind.equals("float")));
                    if (ok) continue;
                    if (expected.equals(List.of("null"))) { warns.add("ДОПУЩЕНИЕ   " + key + "  (в образцах всегда null, тип неизвестен; в моке " + kind + ")"); continue; }
                    if (kind.equals("int") && expected.contains("float")) warns.add("ЦЕЛОЕ        " + key + "  (в образцах дробное, в моке целое)");
                    else errors.add("ТИП          " + key + "  (в образцах " + expected + ", в моке " + kind + ")");
                }
                if (d.get("values") instanceof List<?> allowed) {
                    for (String v : s.vals) if (!allowed.contains(v) && !enums.contains(v)) errors.add("ENUM         " + key + "  (значение не из SDL: проверьте регистр и написание)");
                }
            }
            for (Map.Entry<String, Object> pe : prof.entrySet()) {
                String path = pe.getKey().equals("$") ? "" : pe.getKey();
                if (path.isEmpty() || !(pe.getValue() instanceof Map<?, ?> d) || Boolean.TRUE.equals(d.get("optional"))) continue;
                int dot = Math.max(path.lastIndexOf('.'), -1);
                String parent = dot < 0 ? "" : path.substring(0, dot);
                if (path.endsWith("[]")) continue;                       // элементы массивов: проверяются через родителя
                Stat ps = c.st.get(parent);
                if (ps == null) continue;                                // родителя нет (null/пустой список): не ошибка
                int parentObjs = ps.types.getOrDefault("object", 0);
                if (parentObjs == 0) continue;
                Stat cs = c.st.get(path);
                Stat tn = c.st.get(parent + ".__typename");
                boolean variants = tn != null && tn.vals.size() > 1;   // у родителя разные __typename: поле может зависеть от типа
                List<String> target = variants ? warns : errors;
                String tag = variants ? "ВАРИАНТ      " : "ОТСУТСТВУЕТ  ";
                if (cs == null) target.add(tag + path + "  (в реальных образцах есть всегда, в моке нет ни в одном объекте)");
                else if (cs.n < parentObjs) target.add(tag + path + "  (в моке есть в " + cs.n + " из " + parentObjs + " объектов)");
            }
            System.out.println("\n" + fileName(f) + ": ошибок " + errors.size() + ", предупреждений " + warns.size());
            errors.stream().distinct().limit(30).forEach(x -> System.out.println("  " + x));
            warns.stream().distinct().limit(15).forEach(x -> System.out.println("  " + x));
            if (!errors.isEmpty()) errorFiles++;
        }
        System.out.println("\nФайлов: " + files.size() + ", с ошибками: " + errorFiles);
        return errorFiles == 0 ? 0 : 1;
    }

    /** Если путь лежит внутри массива, который в образцах всегда пуст, вернуть путь этого массива. */
    static String unknownArray(Map<String, Object> prof, String key) {
        int i = key.indexOf("[]");
        while (i >= 0) {
            String arr = key.substring(0, i);
            if (prof.get(arr) instanceof Map<?, ?> d && Boolean.TRUE.equals(d.get("empty_seen"))
                    && d.get("array_len") instanceof List<?> l && l.size() == 2
                    && l.get(1) instanceof Json.Num n && n.raw().equals("0")) return arr;
            i = key.indexOf("[]", i + 2);
        }
        return null;
    }

    // ------------------------------------------------------------------ проверка моков на утечки

    static int check(Path dir) throws IOException {
        Path hp = OUT.resolve("real_hashes.txt");
        if (!Files.exists(hp)) {
            System.out.println("Нет " + hp + ": сначала запустите профилирование.");
            return 2;
        }
        Set<String> real = new HashSet<>(Files.readAllLines(hp));
        if (Files.exists(ALLOWLIST)) {
            for (String l : Files.readAllLines(ALLOWLIST)) if (!l.isBlank()) real.remove(sha(l.strip()));
        }
        if (!Files.isDirectory(dir)) {
            System.out.println("Нет папки " + dir + " с готовыми моками.");
            return 2;
        }
        List<Path> files;
        try (Stream<Path> s = Files.walk(dir)) {
            files = s.filter(p -> p.toString().endsWith(".json")).sorted().toList();
        }
        List<String> leaks = new ArrayList<>(), warns = new ArrayList<>();
        for (Path f : files) {
            try {
                scan(Json.parse(Files.readString(f, StandardCharsets.UTF_8)), "", false, real, leaks, warns, f.toString());
            } catch (RuntimeException e) {
                System.out.println("не разобран " + f + ": " + e.getMessage());
            }
        }
        System.out.println("Проверено файлов: " + files.size());
        if (!warns.isEmpty()) {
            Map<String, Integer> grouped = new LinkedHashMap<>();
            for (String w : warns) grouped.merge(w.replaceAll("\\[\\d+\\]", "[]"), 1, Integer::sum);
            System.out.println("\nЭвристика (email/телефон не из вымышленного диапазона): проверьте вручную (" + grouped.size() + "):");
            grouped.forEach((w, n) -> System.out.println("  " + w + (n > 1 ? "  x" + n : "")));
        }
        if (leaks.isEmpty()) {
            System.out.println("\nOK: совпадений с реальными значениями не найдено.");
            return 0;
        }
        System.out.println("\nУТЕЧКА: значения совпали с реальными (" + leaks.size() + "), значения не показываю:");
        leaks.stream().limit(100).forEach(w -> System.out.println("  " + w));
        System.out.println("Если это безобидное значение (код валюты и т.п.), добавьте его в allowlist.txt (по строке на значение).");
        return 1;
    }

    static void scan(Object n, String path, boolean noHash, Set<String> real,
                     List<String> leaks, List<String> warns, String file) {
        if (n instanceof Map<?, ?> m) {
            for (Map.Entry<?, ?> e : m.entrySet()) {
                String k = String.valueOf(e.getKey());
                scan(e.getValue(), path.isEmpty() ? k : path + "." + k, k.equals("__typename"), real, leaks, warns, file);
            }
        } else if (n instanceof List<?> l) {
            for (int i = 0; i < l.size(); i++) scan(l.get(i), path + "[" + i + "]", noHash, real, leaks, warns, file);
        } else if (!noHash) {
            String v = null;
            if (n instanceof String s) {
                if (s.length() >= 3) v = s;
                boolean fakeMail = s.matches("(?is).*@example\\.(com|org|net)\\s*$|.*\\.test\\s*$");
                if (RE_EMAIL.matcher(s).find() && !fakeMail) warns.add(file + ": " + path + "  [похоже на email]");
                else if (looksPhone(s)) warns.add(file + ": " + path + "  [похоже на телефон]");
            } else if (n instanceof Json.Num num && num.isInt()) {
                String d = num.raw().replace("-", "");
                if (d.length() >= 6) v = d;
            }
            if (v != null && real.contains(sha(v))) leaks.add(file + ": " + path);
        }
    }

    // ------------------------------------------------------------------ вывод JSON

    static String toJson(Object o) {
        StringBuilder b = new StringBuilder();
        write(o, b, 0);
        return b.append('\n').toString();
    }

    static boolean flat(Object o) {
        if (o instanceof List<?> l) return l.stream().allMatch(ShapeProfile::flat);
        return !(o instanceof Map);
    }

    static void write(Object o, StringBuilder b, int ind) {
        if (o instanceof Map<?, ?> m) {
            if (m.isEmpty()) { b.append("{}"); return; }
            b.append("{\n");
            int k = 0;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                b.append("  ".repeat(ind + 1));
                quote(String.valueOf(e.getKey()), b);
                b.append(": ");
                write(e.getValue(), b, ind + 1);
                if (++k < m.size()) b.append(',');
                b.append('\n');
            }
            b.append("  ".repeat(ind)).append('}');
        } else if (o instanceof List<?> l) {
            if (flat(l)) {
                b.append('[');
                for (int i = 0; i < l.size(); i++) { if (i > 0) b.append(", "); write(l.get(i), b, ind); }
                b.append(']');
            } else {
                b.append("[\n");
                for (int i = 0; i < l.size(); i++) {
                    b.append("  ".repeat(ind + 1));
                    write(l.get(i), b, ind + 1);
                    if (i < l.size() - 1) b.append(',');
                    b.append('\n');
                }
                b.append("  ".repeat(ind)).append(']');
            }
        } else if (o instanceof String s) {
            quote(s, b);
        } else {
            b.append(o);
        }
    }

    static void quote(String s, StringBuilder b) {
        b.append('"');
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> { if (c < 0x20) b.append(String.format("\\u%04x", (int) c)); else b.append(c); }
            }
        }
        b.append('"');
    }

    // ------------------------------------------------------------------ мини-парсер JSON

    static final class Json {
        record Num(String raw, boolean isInt) {}

        private final String s;
        private int i;

        private Json(String s) { this.s = s; }

        static Object parse(String text) {
            if (text.startsWith("\uFEFF")) text = text.substring(1);
            Json j = new Json(text);
            Object v = j.value();
            j.ws();
            if (j.i != j.s.length()) throw j.err("лишние символы после JSON");
            return v;
        }

        private RuntimeException err(String m) { return new IllegalArgumentException(m + " (позиция " + i + ")"); }

        private void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }

        private char next() {
            if (i >= s.length()) throw err("неожиданный конец");
            return s.charAt(i++);
        }

        private Object value() {
            ws();
            if (i >= s.length()) throw err("неожиданный конец");
            switch (s.charAt(i)) {
                case '{': return obj();
                case '[': return arr();
                case '"': return str();
                case 't': lit("true"); return Boolean.TRUE;
                case 'f': lit("false"); return Boolean.FALSE;
                case 'n': lit("null"); return null;
                default: return num();
            }
        }

        private void lit(String w) {
            if (!s.startsWith(w, i)) throw err("ожидалось " + w);
            i += w.length();
        }

        private Object num() {
            int st = i;
            while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) i++;
            if (st == i) throw err("неожиданный символ '" + s.charAt(i) + "'");
            String raw = s.substring(st, i);
            return new Num(raw, raw.chars().noneMatch(c -> c == '.' || c == 'e' || c == 'E'));
        }

        private String str() {
            if (next() != '"') throw err("ожидалась строка");
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = next();
                if (c == '"') return b.toString();
                if (c != '\\') { b.append(c); continue; }
                char e = next();
                switch (e) {
                    case 'n': b.append('\n'); break;
                    case 't': b.append('\t'); break;
                    case 'r': b.append('\r'); break;
                    case 'b': b.append('\b'); break;
                    case 'f': b.append('\f'); break;
                    case '/': case '\\': case '"': b.append(e); break;
                    case 'u':
                        if (i + 4 > s.length()) throw err("плохой \\u");
                        b.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        i += 4;
                        break;
                    default: throw err("неизвестная escape-последовательность");
                }
            }
        }

        private List<Object> arr() {
            List<Object> l = new ArrayList<>();
            i++;
            ws();
            if (i < s.length() && s.charAt(i) == ']') { i++; return l; }
            while (true) {
                l.add(value());
                ws();
                char c = next();
                if (c == ',') continue;
                if (c == ']') return l;
                throw err("ожидалось , или ]");
            }
        }

        private Map<String, Object> obj() {
            Map<String, Object> m = new LinkedHashMap<>();
            i++;
            ws();
            if (i < s.length() && s.charAt(i) == '}') { i++; return m; }
            while (true) {
                ws();
                String k = str();
                ws();
                if (next() != ':') throw err("ожидалось :");
                m.put(k, value());
                ws();
                char c = next();
                if (c == ',') continue;
                if (c == '}') return m;
                throw err("ожидалось , или }");
            }
        }
    }

    // ------------------------------------------------------------------ SDL: enum и вырезка фрагмента

    static final class Sdl {
        record Field(String name, String type, List<String> argTypes, String text) {}

        static final class Def {
            String kind, name;
            final StringBuilder text = new StringBuilder();
            final List<Field> fields = new ArrayList<>();
            final List<String> implementsList = new ArrayList<>();
            final List<String> members = new ArrayList<>();

            Field field(String n) {
                for (Field f : fields) if (f.name().equals(n)) return f;
                return null;
            }
        }

        static final Pattern HEADER = Pattern.compile("^(extend\\s+)?(type|interface|input|enum|union|scalar|schema)\\s*(\\w*)");
        static final Pattern FIELD = Pattern.compile("(\\w+)\\s*(\\((?:[^()]|\\([^()]*\\))*\\))?\\s*:\\s*([\\[\\]\\w!]+)");

        final Map<String, Def> defs = new LinkedHashMap<>();
        final Set<String> enumValues = new HashSet<>();
        String queryRoot = "Query", mutationRoot = "Mutation";
        boolean loaded;

        static Sdl load(Path dir) throws IOException {
            Sdl sdl = new Sdl();
            if (!Files.isDirectory(dir)) return sdl;
            StringBuilder all = new StringBuilder();
            try (Stream<Path> s = Files.list(dir)) {
                for (Path p : s.filter(x -> x.toString().matches(".*\\.(graphqls?|gql)$")).sorted().toList()) {
                    all.append(Files.readString(p, StandardCharsets.UTF_8)).append("\n");
                }
            }
            if (all.length() == 0) return sdl;
            sdl.parse(all.toString());
            sdl.loaded = true;
            return sdl;
        }

        void parse(String text) {
            String t = text.replaceAll("\"\"\"[\\s\\S]*?\"\"\"", "");          // описания
            t = t.replaceAll("(?m)^\\s*\"(?:[^\"\\\\]|\\\\.)*\"\\s*$", "");    // однострочные описания
            t = t.replaceAll("#[^\\n]*", "");                                    // комментарии
            t = t.replaceAll("@\\w+(\\([^)]*\\))?", "");                         // директивы
            String[] chunks = t.split("(?m)^(?=(?:extend\\s+)?(?:type|interface|input|enum|union|scalar|directive|schema)\\b)");
            for (String raw : chunks) {
                String chunk = raw.strip();
                Matcher h = HEADER.matcher(chunk);
                if (!h.find()) continue;
                String kind = h.group(2), name = h.group(3);
                if (kind.equals("schema")) {
                    Matcher q = Pattern.compile("query\\s*:\\s*(\\w+)").matcher(chunk);
                    if (q.find()) queryRoot = q.group(1);
                    Matcher mu = Pattern.compile("mutation\\s*:\\s*(\\w+)").matcher(chunk);
                    if (mu.find()) mutationRoot = mu.group(1);
                    continue;
                }
                if (name.isEmpty()) continue;
                Def d = defs.computeIfAbsent(name, k -> new Def());
                d.kind = kind;
                d.name = name;
                d.text.append(chunk.replaceAll("\\n{3,}", "\n\n")).append("\n\n");
                int open = chunk.indexOf('{'), close = chunk.lastIndexOf('}');
                String header = open < 0 ? chunk : chunk.substring(0, open);
                String body = open >= 0 && close > open ? chunk.substring(open + 1, close) : "";
                switch (kind) {
                    case "type", "interface", "input" -> {
                        Matcher im = Pattern.compile("implements\\s+(.*)", Pattern.DOTALL).matcher(header);
                        if (im.find()) for (String s : im.group(1).split("[&,\\s]+")) if (!s.isEmpty()) d.implementsList.add(s);
                        Matcher fm = FIELD.matcher(body);
                        while (fm.find()) {
                            List<String> argTypes = new ArrayList<>();
                            if (fm.group(2) != null) {
                                Matcher at = Pattern.compile(":\\s*([\\[\\]\\w!]+)").matcher(fm.group(2));
                                while (at.find()) argTypes.add(bare(at.group(1)));
                            }
                            d.fields.add(new Field(fm.group(1), bare(fm.group(3)), argTypes, fm.group().replaceAll("\\s+", " ").strip()));
                        }
                    }
                    case "enum" -> {
                        Matcher vm = Pattern.compile("\\w+").matcher(body);
                        while (vm.find()) { d.members.add(vm.group()); enumValues.add(vm.group()); }
                    }
                    case "union" -> {
                        int eq = chunk.indexOf('=');
                        if (eq >= 0) {
                            Matcher vm = Pattern.compile("\\w+").matcher(chunk.substring(eq + 1));
                            while (vm.find()) d.members.add(vm.group());
                        }
                    }
                    default -> { }
                }
            }
        }

        static String bare(String t) { return t.replaceAll("[\\[\\]!]", ""); }

        Set<String> closure(Collection<String> roots, Set<String> exclude) {
            Deque<String> q = new ArrayDeque<>(roots);
            Set<String> seen = new LinkedHashSet<>();
            while (!q.isEmpty()) {
                String n = q.poll();
                if (seen.contains(n) || exclude.contains(n)) continue;
                Def d = defs.get(n);
                if (d == null) continue;
                seen.add(n);
                for (Field f : d.fields) { q.add(f.type()); q.addAll(f.argTypes()); }
                q.addAll(d.implementsList);
                if (d.kind.equals("union")) q.addAll(d.members);
                if (d.kind.equals("interface")) {
                    for (Def o : defs.values()) if (o.implementsList.contains(n)) q.add(o.name);
                }
            }
            return seen;
        }

        /** Для запроса "agentReceivables.list": цепочка полей от Query + все типы, достижимые из результата. */
        String slice(String queryName, Set<String> observed, Set<String> extraRoots, StringBuilder warn) {
            String[] chain = queryName.split("\\.");
            Def cur = null;
            for (String r : List.of(queryRoot, mutationRoot, "Subscription")) {
                Def d = defs.get(r);
                if (d != null && d.field(chain[0]) != null) { cur = d; break; }
            }
            if (cur == null) {
                warn.append("поле '").append(chain[0]).append("' не найдено в Query/Mutation (в запросе алиас? имя файла другое?)");
                return null;
            }
            StringBuilder out = new StringBuilder();
            Set<String> chainTypes = new LinkedHashSet<>();
            Set<String> roots = new LinkedHashSet<>();
            for (int i = 0; i < chain.length; i++) {
                Field f = cur.field(chain[i]);
                if (f == null) {
                    warn.append("в типе ").append(cur.name).append(" нет поля '").append(chain[i]).append("'");
                    return null;
                }
                out.append("type ").append(cur.name).append(" {\n  ").append(f.text()).append("\n}\n\n");
                chainTypes.add(cur.name);
                roots.addAll(f.argTypes());
                if (i < chain.length - 1) {
                    cur = defs.get(f.type());
                    if (cur == null) { warn.append("тип ").append(f.type()).append(" не найден"); return null; }
                } else {
                    Def last = defs.get(f.type());
                    List<Field> kept = new ArrayList<>();
                    if (last != null && !observed.isEmpty() && !last.fields.isEmpty()) {
                        for (Field x : last.fields) if (observed.contains(x.name())) kept.add(x);
                    }
                    if (kept.isEmpty()) {
                        roots.add(f.type());
                    } else {
                        // только поля, пришедшие в ответе; их типы подтянутся целиком
                        out.append(last.kind).append(' ').append(last.name).append(" {\n");
                        for (Field x : kept) {
                            out.append("  ").append(x.text()).append('\n');
                            roots.add(x.type());
                            roots.addAll(x.argTypes());
                        }
                        out.append("}\n\n");
                        chainTypes.add(last.name);
                    }
                }
            }
            for (String t : extraRoots) if (defs.containsKey(t)) roots.add(t);
            for (String n : closure(roots, chainTypes)) out.append(defs.get(n).text);
            return out.toString().replaceAll("\\n{3,}", "\n\n").strip() + "\n";
        }
    }
}