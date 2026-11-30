import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.*;

/**
 * Генератор синтетических моков для запроса agentReceivables (список ДЗ по торговым агентам).
 * Все значения вымышленные: имена из списков ниже, ID через UUID по счётчику, суммы случайные (seed фиксирован).
 *
 * Запуск без аргументов: 32 агента, лимит 10 -> 4 файла в generated/.
 *   аргумент 1: дата "сегодня" (yyyy-MM-dd), по умолчанию сегодня; от неё считаются paymentDate/toPay
 *   аргумент 2: число агентов (по умолчанию 32)
 *   аргумент 3: лимит страницы (по умолчанию 10)
 *
 * Структура и порядок ключей повторяют profile.json реального ответа.
 */
public class GenerateAgentReceivables {

    static final Path OUT = Path.of("generated");
    static final String TZ = "+03:00"; // в профиле видна только форма смещения (+dd:dd)

    static final String[] SURNAMES = {"Тестов", "Образцов", "Макетов", "Пробный", "Фиктивнов", "Условнов", "Примеров",
            "Шаблонов", "Эталонов", "Вымышлёнов", "Демонстров", "Черновиков", "Стендов", "Моков", "Заглушкин"};
    static final String[] NAMES = {"Иван", "Анна", "Пётр", "Мария", "Олег", "Елена"}; // обычные имена + вымышленные фамилии
    static final String[] INITIALS = {"Т.Т.", "О.О.", "М.М.", "П.П.", "С.С."};
    static final String[] FIRMS = {"Макетстрой", "Тестторг", "Образцовая лавка", "Пробаснаб", "Заглушкин и сыновья", "Стендсервис"};
    static final String[] LEGAL = {"ООО", "ЗАО", "ОАО"};
    static final String[] CITIES = {"Вымышленск", "Тестоград", "Примерово", "Макетово"};
    static final String[] STREETS = {"Тестовая", "Образцовая", "Макетная", "Пробная", "Фиктивная"};

    static Random rnd;
    static LocalDate today;
    static int addrSeq = 9_100_000, invSeq = 0;

    public static void main(String[] args) throws IOException {
        today = args.length > 0 ? LocalDate.parse(args[0]) : LocalDate.now();
        int agents = args.length > 1 ? Integer.parseInt(args[1]) : 32;
        int limit = args.length > 2 ? Integer.parseInt(args[2]) : 10;
        rnd = new Random(42);

        List<String> all = new ArrayList<>();
        for (int i = 0; i < agents; i++) all.add(agent(i));

        Files.createDirectories(OUT);
        int pages = (agents + limit - 1) / limit;
        for (int p = 0; p < pages; p++) {
            int from = p * limit, to = Math.min(agents, from + limit);
            StringBuilder b = new StringBuilder();
            b.append("{\n  \"data\": {\n    \"agentReceivables\": {\n      \"list\": [\n");
            for (int i = from; i < to; i++) {
                b.append(indent(all.get(i), 8));
                b.append(i < to - 1 ? ",\n" : "\n");
            }
            b.append("      ],\n      \"page\": {\n        \"total\": ").append(agents)
                    .append(",\n        \"limit\": ").append(limit).append("\n      }\n    }\n  }\n}\n");
            String name = "agentReceivables__page" + (p + 1) + "_of_" + pages + "_" + (to - from) + "items.json";
            Files.writeString(OUT.resolve(name), b.toString(), StandardCharsets.UTF_8);
            System.out.println("generated/" + name + "  (агенты " + (from + 1) + ".." + to + ")");
        }
        System.out.println("Дата 'сегодня' для сроков оплаты: " + today);
    }

    // ---------------------------------------------------------------- агент

    static String agent(int i) {
        // особые случаи для проверки UI
        int addrCount = switch (i) {
            case 3 -> 14;           // много адресов
            case 10 -> 2;           // агент без долга: у всех адресов пустые счета
            case 20 -> 2;
            default -> 2 + rnd.nextInt(4);
        };
        boolean noDebt = i == 10;

        String fullName;
        if (i == 6) fullName = pick(SURNAMES) + " " + pick(NAMES) + " _" + code();           // пробел перед "_"
        else if (i == 15) fullName = pick(SURNAMES) + " " + pick(NAMES) + " - торговый представитель"; // длинное имя
        else fullName = pick(SURNAMES) + " " + pick(NAMES) + "_" + code();

        long totalOverdue = 0;
        StringBuilder addrs = new StringBuilder();
        for (int a = 0; a < addrCount; a++) {
            long[] overdueOut = new long[1];
            addrs.append(indent(address(i, a, noDebt, overdueOut), 6));
            addrs.append(a < addrCount - 1 ? ",\n" : "\n");
            totalOverdue += overdueOut[0];
        }
        StringBuilder b = new StringBuilder();
        b.append("{\n  \"tradingAgent\": {\n    \"id\": \"").append(uuid("agent-" + i))
                .append("\",\n    \"fullName\": ").append(q(fullName)).append("\n  },\n");
        b.append("  \"deliveryAddresses\": [\n").append(addrs).append("  ],\n");
        b.append("  \"totalOverdueReceivables\": ").append(money(totalOverdue)).append("\n}");
        return b.toString();
    }

    // ---------------------------------------------------------------- адрес

    static String address(int agent, int a, boolean noDebt, long[] overdueOut) {
        int id = addrSeq++;
        String contractor = switch (rnd.nextInt(3)) {
            case 0 -> pick(SURNAMES) + " " + pick(INITIALS) + " ИП";
            case 1 -> pick(SURNAMES) + " " + pick(INITIALS).replace(".", ". ").trim() + " ИП";
            default -> pick(FIRMS) + " " + pick(LEGAL);
        };
        // title: nullable, часто повторяет название контрагента
        String title = rnd.nextInt(5) == 0 ? null : contractor;
        String shortAddress = pick(CITIES) + " г, д." + (1 + rnd.nextInt(150)) + ", " + pick(STREETS) + " ул";
        boolean prohibited = rnd.nextInt(8) == 0;

        int invCount = noDebt ? 0 : (rnd.nextInt(4) == 0 ? 0 : 1 + rnd.nextInt(6));
        long overdue = 0;
        StringBuilder items = new StringBuilder();
        for (int k = 0; k < invCount; k++) {
            long[] od = new long[1];
            items.append(indent(invoice(agent, a, k, od), 8));
            items.append(k < invCount - 1 ? ",\n" : "\n");
            overdue += od[0];
        }
        overdueOut[0] = overdue;

        StringBuilder b = new StringBuilder();
        b.append("{\n  \"id\": ").append(id).append(",\n");
        b.append("  \"title\": ").append(title == null ? "null" : q(title)).append(",\n");
        b.append("  \"shortAddress\": ").append(q(shortAddress)).append(",\n");
        b.append("  \"contractor\": {\n    \"name\": ").append(q(contractor))
                .append(",\n    \"isShipmentProhibited\": ").append(prohibited).append("\n  },\n");
        b.append("  \"invoiceContainer\": {\n    \"info\": {\n      \"summaryOverdueReceivable\": ")
                .append(money(overdue)).append("\n    },\n    \"items\": [");
        if (invCount == 0) b.append("]\n  }\n}");
        else b.append("\n").append(items).append("    ]\n  }\n}");
        return b.toString();
    }

    // ---------------------------------------------------------------- счёт

    static String invoice(int agent, int a, int k, long[] overdueOut) {
        int n = invSeq++;
        // граничные значения срока оплаты вперемешку со случайными
        int[] edge = {0, -1, 1, -365, 30};
        int toPay = n % 11 == 0 ? edge[(n / 11) % edge.length]
                : (rnd.nextInt(3) == 0 ? 1 + rnd.nextInt(25) : -(1 + rnd.nextInt(120)));
        boolean overdue = toPay < 0;
        LocalDate pay = today.plusDays(toPay);
        LocalDate date = pay.minusDays(7 + rnd.nextInt(24));

        long sum = n == 5 ? 99_999_999L : 50_000L + (long) rnd.nextInt(20_000_000);   // в копейках
        long receivable = switch (rnd.nextInt(4)) {
            case 0 -> sum;                                   // не оплачен совсем
            case 1 -> sum / 2;                               // частичная оплата
            case 2 -> Math.max(1, sum - rnd.nextInt((int) Math.min(sum, 1_000_000)));
            default -> 100L + rnd.nextInt(500_000);          // почти оплачен
        };
        receivable = Math.min(receivable, sum);
        if (overdue) overdueOut[0] = receivable;

        String number = String.format("%02d%c%07d", 90 + rnd.nextInt(10), "TXH".charAt(rnd.nextInt(3)), 9_000_000 + n);
        StringBuilder b = new StringBuilder();
        b.append("{\n");
        b.append("  \"__typename\": \"Invoice\",\n");
        b.append("  \"guid\": \"").append(uuid("inv-" + n)).append("\",\n");
        b.append("  \"number\": \"").append(number).append("\",\n");
        b.append("  \"date\": \"").append(date).append("T00:00:00").append(TZ).append("\",\n");
        b.append("  \"sum\": ").append(money(sum)).append(",\n");
        b.append("  \"receivable\": ").append(money(receivable)).append(",\n");
        b.append("  \"paymentDate\": \"").append(pay).append("T00:00:00").append(TZ).append("\",\n");
        b.append("  \"toPay\": ").append(toPay).append(",\n");
        b.append("  \"isOverdue\": ").append(overdue).append("\n}");
        return b.toString();
    }

    // ---------------------------------------------------------------- утилиты

    static String pick(String[] a) { return a[rnd.nextInt(a.length)]; }

    static String code() {
        String c = "АБВКМНПРСТ";
        return "" + c.charAt(rnd.nextInt(c.length())) + c.charAt(rnd.nextInt(c.length()));
    }

    static String uuid(String seed) {
        return UUID.nameUUIDFromBytes(("mock-" + seed).getBytes(StandardCharsets.UTF_8)).toString();
    }

    /** Копейки -> число JSON: 0 как 0, остальное с двумя знаками (как смесь int/float в реальном профиле). */
    static String money(long cents) {
        return cents == 0 ? "0" : String.format(Locale.ROOT, "%d.%02d", cents / 100, cents % 100);
    }

    static String q(String s) { return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""; }

    static String indent(String block, int spaces) {
        String pad = " ".repeat(spaces);
        StringBuilder b = new StringBuilder();
        String[] lines = block.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            b.append(pad).append(lines[i]);
            if (i < lines.length - 1) b.append('\n');
        }
        return b.toString();
    }
}
