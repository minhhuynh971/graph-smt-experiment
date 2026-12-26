package xacbench.paperprofile;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import javax.xml.stream.*;

/** Separate closed-fragment generator; does not invoke the legacy random sampler. */
public final class PaperDatasetGenerator {
    static final String NS = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
    static final String FN = "urn:oasis:names:tc:xacml:1.0:function:";
    static final String DT = "http://www.w3.org/2001/XMLSchema#";
    static final String SUBJECT = "subject", RESOURCE = "resource", LEVEL = "level", ACTION = "action";
    static final String HISTORY = "history", DESTINATION = "destination", STATE = "resource_state";
    static final List<String> FAMILIES = List.of("insert-delete", "forbidden-transitive", "protected-state-modification");
    static final Set<String> KEYS = Set.of("source_rules", "duplicate_copies", "subset_rules", "union_rules",
            "safety_instances_per_family", "seed", "subject.values", "resource.values", "level.values", "output", "duplicate_layout",
            "multi_constraint_families", "multi_constraint_context",
            "stress_participant_subjects", "stress_cross_resources", "stress_level_bands",
            "stress_guard_level_min", "stress_shared_action_percent");

    record Config(int n, int duplicates, int subsets, int unions, int instances, long seed,
                  List<String> subjects, List<String> resources, List<Integer> levels, String layout) {
        Config {
            if (!Set.of("distributed", "terminal-cluster").contains(layout))
                throw new IllegalArgumentException("duplicate_layout must be distributed or terminal-cluster");
            boolean cluster = layout.equals("terminal-cluster");
            if (cluster && (duplicates < 1 || instances > 1))
                throw new IllegalArgumentException("terminal-cluster requires positive copies and at most one singleton instance per family");
            if (n < 1 || duplicates < 0 || subsets < 0 || unions < 0 || instances < 0)
                throw new IllegalArgumentException("counts must be nonnegative and source_rules positive");
            long occupied = (cluster ? duplicates + 1L : 2L * duplicates) + 2L * subsets + 3L * unions;
            long filler = n - occupied;
            if (filler < 0 || (instances > 0 && filler < 2L * instances))
                throw new IllegalArgumentException("not enough rule slots for motifs and safety authorizers");
            long contexts = (cluster ? 1L : duplicates) + (long) subsets + unions + filler;
            if (contexts > (long) subjects.size() * resources.size())
                throw new IllegalArgumentException("requested unique contexts exceed subject/resource domain capacity");
            if ((subsets > 0 || unions > 0) && !levels.contains(1))
                throw new IllegalArgumentException("subset/union motifs require level 1");
            if (subsets > 0 && levels.size() < 2)
                throw new IllegalArgumentException("strict subsets require at least two level values");
            if (unions > 0 && (!levels.containsAll(List.of(0, 1, 2))
                    || levels.stream().noneMatch(v -> v < 0) || levels.stream().noneMatch(v -> v > 2)))
                throw new IllegalArgumentException("union motifs require 0,1,2 and values below 0 and above 2");
        }
        boolean cluster() { return layout.equals("terminal-cluster"); }
        int filler() { return n - (cluster() ? duplicates + 1 : 2 * duplicates) - 2 * subsets - 3 * unions; }
        Map<String,Object> json() { return map("source_rules", n, "duplicate_copies", duplicates,
                "subset_rules", subsets, "union_rules", unions, "safety_instances_per_family", instances,
                "seed", seed, "subject_values", subjects, "resource_values", resources, "level_values", levels, "duplicate_layout", layout); }
    }
    record Context(String subject, String resource) {}
    record Atom(String attribute, String op, Object value) {
        Map<String,Object> json() { return map("attribute_id", attribute, "op", op, "value", value); }
    }
    record Unit(String id, String contextId, Context context, String action, List<Atom> atoms, String role, String motif) {}

    public static void main(String[] args) throws Exception {
        Path configPath = null, output = null;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--config" -> { if (++i == args.length) throw new IllegalArgumentException("missing config path"); configPath = Path.of(args[i]); }
                case "--output" -> { if (++i == args.length) throw new IllegalArgumentException("missing output path"); output = Path.of(args[i]); }
                case "--help" -> { System.out.println("java -jar paper-profile.jar --config FILE.properties [--output NEW_DIRECTORY]"); return; }
                default -> throw new IllegalArgumentException("unknown argument: " + args[i]);
            }
        }
        if (configPath == null) throw new IllegalArgumentException("--config is required");
        Properties properties = new Properties();
        try (Reader reader = Files.newBufferedReader(configPath, StandardCharsets.UTF_8)) { properties.load(reader); }
        for (String key : properties.stringPropertyNames()) if (!KEYS.contains(key))
            throw new IllegalArgumentException("unknown configuration key: " + key);
        Config c = load(properties);
        if (output == null) {
            String declared = properties.getProperty("output");
            if (declared == null || declared.isBlank()) throw new IllegalArgumentException("--output or output property is required");
            output = configPath.toAbsolutePath().getParent().resolve(declared).normalize();
        }
        if (Files.exists(output)) throw new IllegalArgumentException("output directory already exists; choose a new directory");
        List<Context> contexts = new ArrayList<>();
        for (String s : c.subjects) for (String r : c.resources) contexts.add(new Context(s, r));
        Collections.shuffle(contexts, new Random(c.seed));
        Files.createDirectories(output);
        Files.copy(configPath, output.resolve("generation.properties"));
        List<Object> datasets = new ArrayList<>();
        datasets.add(generate(c, contexts, "baseline", 0, output, configPath));
        for (String family : FAMILIES) for (int i = 0; i < c.instances; i++)
            datasets.add(generate(c, contexts, family, i, output, configPath));
        String multi = properties.getProperty("multi_constraint_families");
        if (multi != null && !multi.isBlank()) {
            List<String> fams = Arrays.stream(multi.split(",", -1)).map(String::trim).toList();
            String mode = properties.getProperty("multi_constraint_context", "disjoint").trim();
            datasets.add(generateMulti(c, contexts, fams, mode, output, configPath));
        }
        String stress = properties.getProperty("stress_participant_subjects");
        if (stress != null && !stress.isBlank()) {
            String vmin = properties.getProperty("stress_guard_level_min", "").trim();
            datasets.add(generateStress(c, contexts, Integer.parseInt(stress.trim()),
                    Integer.parseInt(properties.getProperty("stress_cross_resources", "0").trim()),
                    Integer.parseInt(properties.getProperty("stress_level_bands", "1").trim()),
                    vmin.isEmpty() ? null : Integer.valueOf(vmin),
                    Integer.parseInt(properties.getProperty("stress_shared_action_percent", "0").trim()),
                    output, configPath));
        }
        writeJson(output.resolve("corpus.json"), map("generator", "xacbench-paper-profile/1.1",
                "config", c.json(), "datasets", datasets,
                "scope", "Constructed closed finite singleton Permit-only policies; not a semantics-preserving healthcare conversion."));
        System.out.println("Generated " + datasets.size() + " datasets, each with exactly " + c.n + " source rules: " + output);
    }

    static Config load(Properties p) {
        List<String> subjects = values(p, "subject.values"), resources = values(p, "resource.values");
        List<Integer> levels = values(p, "level.values").stream().map(Integer::valueOf).toList();
        if (new HashSet<>(levels).size() != levels.size()) throw new IllegalArgumentException("duplicate integer domain values");
        return new Config(integer(p, "source_rules"), integer(p, "duplicate_copies"), integer(p, "subset_rules"),
                integer(p, "union_rules"), integer(p, "safety_instances_per_family"),
                Long.parseLong(required(p, "seed")), subjects, resources, levels, p.getProperty("duplicate_layout", "distributed"));
    }
    static String required(Properties p, String key) {
        String v = p.getProperty(key); if (v == null || v.isBlank()) throw new IllegalArgumentException("missing " + key); return v.trim();
    }
    static int integer(Properties p, String key) { return Integer.parseInt(required(p, key)); }
    static List<String> values(Properties p, String key) {
        List<String> list = Arrays.stream(required(p,key).split(",", -1)).map(String::trim).toList();
        if (list.stream().anyMatch(String::isEmpty) || new HashSet<>(list).size() != list.size())
            throw new IllegalArgumentException("empty or duplicate values in " + key);
        for (String s : list) {
            if (s.codePoints().anyMatch(v -> !(v == 9 || v == 10 || v == 13 || (v >= 32 && v <= 0xD7FF)
                    || (v >= 0xE000 && v <= 0xFFFD) || (v >= 0x10000 && v <= 0x10FFFF))))
                throw new IllegalArgumentException("non-XML character in " + key);
        }
        return list;
    }

    static Map<String,Object> generate(Config c, List<Context> contexts, String family, int instance, Path root, Path configPath) throws Exception {
        String datasetId = "n" + c.n + "-" + family + (family.equals("baseline") ? "" : "-" + instance);
        Path out = root.resolve(datasetId); Files.createDirectory(out);
        List<Unit> units = new ArrayList<>(); List<Object> motifs = new ArrayList<>();
        int contextIndex = 0;
        boolean safety = !family.equals("baseline");
        if (c.cluster() && !safety) {
            Context ctx = contexts.get(contextIndex++); String block = "duplicate-cluster";
            Unit anchor = add(units, block, ctx, "read", List.of(), "duplicate-anchor", block);
            for (int i = 0; i < c.duplicates; i++) {
                Unit copy = add(units, block, ctx, "read", List.of(), "duplicate-copy", block);
                motifs.add(map("type", "duplicate", "anchor", anchor.id, "copy", copy.id));
            }
        }
        for (int i = 0; !c.cluster() && i < c.duplicates; i++) {
            Context ctx = contexts.get(contextIndex++); String block = "dup-" + i;
            Unit anchor = add(units, block, ctx, "read", List.of(), "duplicate-anchor", block);
            Unit copy = add(units, block, ctx, "read", List.of(), "duplicate-copy", block);
            motifs.add(map("type", "duplicate", "anchor", anchor.id, "copy", copy.id));
        }
        for (int i = 0; i < c.subsets; i++) {
            Context ctx = contexts.get(contextIndex++); String block = "subset-" + i;
            Unit anchor = add(units, block, ctx, "read", List.of(), "subset-anchor", block);
            Unit child = add(units, block, ctx, "read", List.of(new Atom(LEVEL,"eq",1)), "subset-child", block);
            motifs.add(map("type", "subset", "anchor", anchor.id, "child", child.id));
        }
        for (int i = 0; i < c.unions; i++) {
            Context ctx = contexts.get(contextIndex++); String block = "union-" + i;
            Unit left = add(units, block, ctx, "read", List.of(new Atom(LEVEL,"le",1)), "union-left", block);
            Unit right = add(units, block, ctx, "read", List.of(new Atom(LEVEL,"ge",1)), "union-right", block);
            Unit child = add(units, block, ctx, "read", List.of(new Atom(LEVEL,"ge",0),new Atom(LEVEL,"le",2)), "union-child", block);
            motifs.add(map("type", "union", "peers", List.of(left.id,right.id), "child", child.id));
        }
        Unit prerequisite = null, terminal = null;
        int eventSlot = 2 * instance;
        int fillerSlots = c.filler() + (c.cluster() && safety ? 1 : 0);
        for (int i = 0; i < fillerSlots; i++) {
            if (safety && i == eventSlot) {
                Context ctx = contexts.get(contextIndex++); String block = "events-" + instance;
                String first = family.equals("insert-delete") ? "delete" : family.equals("forbidden-transitive") ? "link-first" : "visit-protected";
                String second = family.equals("insert-delete") ? "insert" : family.equals("forbidden-transitive") ? "link-second" : "modify";
                List<Atom> firstAtoms = family.equals("protected-state-modification") ? List.of(new Atom(STATE,"eq","protected")) : List.of();
                List<Atom> secondAtoms = family.equals("forbidden-transitive") ? List.of(new Atom(DESTINATION,"eq","d0")) : List.of();
                prerequisite = add(units, block, ctx, first, firstAtoms, "prerequisite", block);
                terminal = add(units, block, ctx, second, secondAtoms, c.cluster() ? "terminal-duplicate-anchor" : "terminal", block);
                if (c.cluster()) for (int j = 0; j < c.duplicates; j++) {
                    Unit copy = add(units, block, ctx, second, secondAtoms, "duplicate-copy", block);
                    motifs.add(map("type", "duplicate", "anchor", terminal.id, "copy", copy.id));
                }
                i++;
            } else {
                String block = "background-" + i;
                add(units, block, contexts.get(contextIndex++), "read", List.of(), "background", block);
            }
        }
        if (units.size() != c.n) throw new IllegalStateException("incorrect generated source count");
        List<String> actions = new ArrayList<>(List.of("read"));
        if (safety) { actions.add(prerequisite.action); actions.add(terminal.action); }
        List<Object> attributes = new ArrayList<>(List.of(
                attribute(SUBJECT,"user","categorical",c.subjects), attribute(RESOURCE,"object","categorical",c.resources),
                attribute(LEVEL,"environment","integer",c.levels), attribute(ACTION,"action","categorical",actions)));
        if (safety) attributes.add(attribute(HISTORY,"environment","boolean",List.of(false,true)));
        if (family.equals("forbidden-transitive")) attributes.add(attribute(DESTINATION,"object","categorical",List.of("d0","d1")));
        if (family.equals("protected-state-modification")) attributes.add(attribute(STATE,"object","categorical",List.of("ordinary","protected")));
        Map<String,Object> schema = map("action_id", ACTION, "attributes", attributes);
        writeJson(out.resolve("schema.json"), schema);
        writeXml(out.resolve("policy.xml"),datasetId,units);
        List<Object> rules = new ArrayList<>(), witnesses = new ArrayList<>();
        List<String> independentlyRedundant = new ArrayList<>(), canonicalRemove = new ArrayList<>();
        for (Unit u : units) {
            Map<String,Object> request = request(c,u,safety,family);
            rules.add(map("source_rule_id",u.id,"policy_id",u.contextId,"subject",u.context.subject,"resource",u.context.resource,
                    "action",u.action,"atoms",u.atoms.stream().map(Atom::json).toList(),
                    "role",u.role,"motif",u.motif));
            witnesses.add(map("source_rule_id",u.id,"request",request));
            if (Set.of("duplicate-anchor","terminal-duplicate-anchor","duplicate-copy","subset-child","union-child").contains(u.role)) independentlyRedundant.add(u.id);
            if (Set.of("duplicate-copy","subset-child","union-child").contains(u.role)) canonicalRemove.add(u.id);
        }
        writeJson(out.resolve("rule-witnesses.json"), witnesses);
        writeJson(out.resolve("semantic-model.json"), map("rules",rules,"motifs",motifs,
                "expected_independently_redundant_source_ids",independentlyRedundant,
                "canonical_removal_source_ids",canonicalRemove));
        if (safety) writeScenario(c, family, instance, prerequisite, terminal, units, out);
        Map<String,Object> hashes = new LinkedHashMap<>();
        for (String name : List.of("policy.xml","schema.json","rule-witnesses.json","semantic-model.json"))
            hashes.put(name,sha(out.resolve(name)));
        if (safety) hashes.put("scenario.json",sha(out.resolve("scenario.json")));
        Map<String,Object> manifest = map("generator","xacbench-paper-profile/1.1","dataset_id",datasetId,
                "config",c.json(),"generation_config_sha256",sha(configPath),"source_rule_count",units.size(),
                "expected_initial_occurrences",units.size(),"hashes",hashes,
                "count_definitions",map("duplicate_copies","extra copies; anchor and copy are independently redundant",
                    "subset_rules","narrow source rules","union_rules","source rules requiring at least two peers to cover them",
                    "safety_instances","one separately executed exact singleton monitor per scenario file"));
        writeJson(out.resolve("manifest.json"),manifest);
        return map("id",datasetId,"directory",datasetId,"family",family,"instance",instance,"manifest_sha256",sha(out.resolve("manifest.json")));
    }

    static Unit add(List<Unit> units, String block, Context context, String action, List<Atom> atoms, String role, String motif) {
        Unit u = new Unit(String.format(Locale.ROOT,"R%05d",units.size()),block,context,action,atoms,role,motif); units.add(u); return u;
    }
    static Map<String,Object> attribute(String id,String side,String kind,List<?> domain) { return map("id",id,"side",side,"kind",kind,"domain",domain); }
    static boolean test(Atom a, Object value) {
        return switch(a.op) { case "eq" -> value.equals(a.value); case "le" -> ((Number)value).intValue() <= ((Number)a.value).intValue();
            case "ge" -> ((Number)value).intValue() >= ((Number)a.value).intValue(); default -> throw new IllegalArgumentException("unknown atom"); };
    }
    static Map<String,Object> request(Config c, Unit u, boolean safety, String family) {
        int level = c.levels.stream().filter(v -> u.atoms.stream().filter(a -> a.attribute.equals(LEVEL)).allMatch(a -> test(a,v))).findFirst().orElseThrow();
        Map<String,Object> q = map(SUBJECT,u.context.subject, RESOURCE,u.context.resource, LEVEL,level, ACTION,u.action);
        if (safety) q.put(HISTORY,false);
        if (family.equals("forbidden-transitive")) q.put(DESTINATION,"d0");
        if (family.equals("protected-state-modification")) q.put(STATE,"protected");
        return q;
    }
    /**
     * Optional extension: one policy with several planted ground safety instances (|C| >= 2), each with its own
     * Boolean history attribute "history_j" and its own scenario file "scenario-j.json". The singleton datasets above
     * are generated exactly as before; this method only runs when multi_constraint_families is configured.
     */
    static Map<String,Object> generateMulti(Config c, List<Context> contexts, List<String> fams, String mode, Path root, Path configPath) throws Exception {
        if (fams.size() < 2) throw new IllegalArgumentException("multi_constraint_families needs at least two families");
        for (String f : fams) if (!FAMILIES.contains(f)) throw new IllegalArgumentException("unknown family in multi_constraint_families: " + f);
        if (!Set.of("disjoint", "shared").contains(mode)) throw new IllegalArgumentException("multi_constraint_context must be disjoint or shared");
        if (mode.equals("shared") && new HashSet<>(fams).size() != fams.size())
            throw new IllegalArgumentException("shared context requires distinct families");
        if (c.cluster()) throw new IllegalArgumentException("multi-constraint datasets support the distributed layout only");
        if (c.filler() < 2L * fams.size()) throw new IllegalArgumentException("not enough filler slots for the constraint authorizers");
        int k = fams.size();
        String datasetId = "n" + c.n + "-multi-" + k + "-" + mode + "-" + String.join("+", fams.stream().map(PaperDatasetGenerator::shortName).toList());
        Path out = root.resolve(datasetId); Files.createDirectory(out);
        List<Unit> units = new ArrayList<>(); List<Object> motifs = new ArrayList<>();
        int contextIndex = 0;
        for (int i = 0; i < c.duplicates; i++) {
            Context ctx = contexts.get(contextIndex++); String block = "dup-" + i;
            Unit anchor = add(units, block, ctx, "read", List.of(), "duplicate-anchor", block);
            Unit copy = add(units, block, ctx, "read", List.of(), "duplicate-copy", block);
            motifs.add(map("type", "duplicate", "anchor", anchor.id, "copy", copy.id));
        }
        for (int i = 0; i < c.subsets; i++) {
            Context ctx = contexts.get(contextIndex++); String block = "subset-" + i;
            Unit anchor = add(units, block, ctx, "read", List.of(), "subset-anchor", block);
            Unit child = add(units, block, ctx, "read", List.of(new Atom(LEVEL,"eq",1)), "subset-child", block);
            motifs.add(map("type", "subset", "anchor", anchor.id, "child", child.id));
        }
        for (int i = 0; i < c.unions; i++) {
            Context ctx = contexts.get(contextIndex++); String block = "union-" + i;
            Unit left = add(units, block, ctx, "read", List.of(new Atom(LEVEL,"le",1)), "union-left", block);
            Unit right = add(units, block, ctx, "read", List.of(new Atom(LEVEL,"ge",1)), "union-right", block);
            Unit child = add(units, block, ctx, "read", List.of(new Atom(LEVEL,"ge",0),new Atom(LEVEL,"le",2)), "union-child", block);
            motifs.add(map("type", "union", "peers", List.of(left.id,right.id), "child", child.id));
        }
        Unit[] pre = new Unit[k], term = new Unit[k];
        Context shared = null;
        for (int i = 0; i < c.filler(); i++) {
            int j = i / 2;
            if (i % 2 == 0 && j < k) {
                Context ctx;
                if (mode.equals("shared")) { if (shared == null) shared = contexts.get(contextIndex++); ctx = shared; }
                else ctx = contexts.get(contextIndex++);
                String family = fams.get(j), block = "events-" + j;
                String first = family.equals("insert-delete") ? "delete" : family.equals("forbidden-transitive") ? "link-first" : "visit-protected";
                String second = family.equals("insert-delete") ? "insert" : family.equals("forbidden-transitive") ? "link-second" : "modify";
                List<Atom> firstAtoms = family.equals("protected-state-modification") ? List.of(new Atom(STATE,"eq","protected")) : List.of();
                List<Atom> secondAtoms = family.equals("forbidden-transitive") ? List.of(new Atom(DESTINATION,"eq","d0")) : List.of();
                pre[j] = add(units, block, ctx, first, firstAtoms, "prerequisite", block);
                term[j] = add(units, block, ctx, second, secondAtoms, "terminal", block);
                i++;
            } else {
                String block = "background-" + i;
                add(units, block, contexts.get(contextIndex++), "read", List.of(), "background", block);
            }
        }
        if (units.size() != c.n) throw new IllegalStateException("incorrect generated source count");
        boolean hasFt = fams.contains("forbidden-transitive"), hasPm = fams.contains("protected-state-modification");
        LinkedHashSet<String> actions = new LinkedHashSet<>(List.of("read"));
        for (int j = 0; j < k; j++) { actions.add(pre[j].action); actions.add(term[j].action); }
        List<Object> attributes = new ArrayList<>(List.of(
                attribute(SUBJECT,"user","categorical",c.subjects), attribute(RESOURCE,"object","categorical",c.resources),
                attribute(LEVEL,"environment","integer",c.levels), attribute(ACTION,"action","categorical",new ArrayList<>(actions))));
        for (int j = 0; j < k; j++) attributes.add(attribute(HISTORY + "_" + j,"environment","boolean",List.of(false,true)));
        if (hasFt) attributes.add(attribute(DESTINATION,"object","categorical",List.of("d0","d1")));
        if (hasPm) attributes.add(attribute(STATE,"object","categorical",List.of("ordinary","protected")));
        writeJson(out.resolve("schema.json"), map("action_id", ACTION, "attributes", attributes));
        writeXml(out.resolve("policy.xml"),datasetId,units);
        List<Object> rules = new ArrayList<>(), witnesses = new ArrayList<>();
        List<String> independentlyRedundant = new ArrayList<>(), canonicalRemove = new ArrayList<>();
        boolean[] allFalse = new boolean[k];
        for (Unit u : units) {
            rules.add(map("source_rule_id",u.id,"policy_id",u.contextId,"subject",u.context.subject,"resource",u.context.resource,
                    "action",u.action,"atoms",u.atoms.stream().map(Atom::json).toList(),"role",u.role,"motif",u.motif));
            witnesses.add(map("source_rule_id",u.id,"request",multiRequest(c,u,allFalse,hasFt,hasPm)));
            if (Set.of("duplicate-anchor","duplicate-copy","subset-child","union-child").contains(u.role)) independentlyRedundant.add(u.id);
            if (Set.of("duplicate-copy","subset-child","union-child").contains(u.role)) canonicalRemove.add(u.id);
        }
        writeJson(out.resolve("rule-witnesses.json"), witnesses);
        writeJson(out.resolve("semantic-model.json"), map("rules",rules,"motifs",motifs,
                "expected_independently_redundant_source_ids",independentlyRedundant,"canonical_removal_source_ids",canonicalRemove));
        Unit read = units.stream().filter(u -> u.action.equals("read")).findFirst().orElse(null);
        List<String> scenarioFiles = new ArrayList<>();
        for (int j = 0; j < k; j++) {
            String family = fams.get(j), hist = HISTORY + "_" + j;
            List<Atom> binding = List.of(new Atom(SUBJECT,"eq",pre[j].context.subject), new Atom(RESOURCE,"eq",pre[j].context.resource));
            List<Atom> firstAtoms = new ArrayList<>(binding), secondAtoms = new ArrayList<>(binding);
            firstAtoms.addAll(pre[j].atoms); secondAtoms.addAll(term[j].atoms);
            if (family.equals("protected-state-modification")) secondAtoms.add(new Atom(STATE,"eq","protected"));
            if (family.equals("forbidden-transitive")) firstAtoms.add(new Atom(DESTINATION,"eq","d0"));
            boolean[] off = new boolean[k], on = new boolean[k]; on[j] = true;
            Map<String,Object> q1 = multiRequest(c,pre[j],off,hasFt,hasPm), q2 = multiRequest(c,term[j],on,hasFt,hasPm);
            Map<String,Object> terminalBefore = multiRequest(c,term[j],off,hasFt,hasPm);
            List<Object> mustAllow = new ArrayList<>(List.of(q1,terminalBefore));
            if (read != null) mustAllow.add(multiRequest(c,read,on,hasFt,hasPm));
            if (family.equals("protected-state-modification")) { Map<String,Object> ordinary = new LinkedHashMap<>(q2); ordinary.put(STATE,"ordinary"); mustAllow.add(ordinary); }
            List<String> observables = new ArrayList<>(List.of(SUBJECT,RESOURCE,LEVEL,ACTION));
            if (family.equals("forbidden-transitive")) observables.add(DESTINATION);
            if (family.equals("protected-state-modification")) observables.add(STATE);
            final Unit t = term[j];
            Map<String,Object> scenario = map("id",family+"-c"+j,"family",family,"exact",true,
                    "initial_monitor_state","cold","history_attribute_id",hist,"binding_attribute_ids",List.of(SUBJECT,RESOURCE),
                    "observable_attribute_ids",observables,"requires_system_state",false,
                    "prerequisite",map("action",pre[j].action,"predicates",firstAtoms.stream().map(Atom::json).toList()),
                    "terminal",map("action",t.action,"predicates",secondAtoms.stream().map(Atom::json).toList()),
                    "prerequisite_source_id",pre[j].id,"terminal_source_id",t.id,"authorized_bad_trace",List.of(q1,q2),
                    "terminal_source_ids",units.stream().filter(u -> u.action.equals(t.action) && u.context.equals(t.context)).map(u -> u.id).toList(),
                    "must_allow_decision_inputs",mustAllow,"constraint_index",j,"constraint_count",k,"context_mode",mode);
            String name = "scenario-" + j + ".json"; writeJson(out.resolve(name), scenario); scenarioFiles.add(name);
        }
        Map<String,Object> hashes = new LinkedHashMap<>();
        for (String name : List.of("policy.xml","schema.json","rule-witnesses.json","semantic-model.json")) hashes.put(name,sha(out.resolve(name)));
        for (String name : scenarioFiles) hashes.put(name,sha(out.resolve(name)));
        Map<String,Object> manifest = map("generator","xacbench-paper-profile/1.1+multi","dataset_id",datasetId,
                "config",c.json(),"multi_constraint",map("families",fams,"context",mode,"scenario_files",scenarioFiles),
                "generation_config_sha256",sha(configPath),"source_rule_count",units.size(),
                "expected_initial_occurrences",units.size(),"hashes",hashes,
                "count_definitions",map("duplicate_copies","extra copies; anchor and copy are independently redundant",
                    "subset_rules","narrow source rules","union_rules","source rules requiring at least two peers to cover them",
                    "multi_constraint","k ground instances planted in one policy; each has its own history attribute and scenario file"));
        writeJson(out.resolve("manifest.json"),manifest);
        return map("id",datasetId,"directory",datasetId,"family","multi","instance",0,"manifest_sha256",sha(out.resolve("manifest.json")));
    }
    /**
     * Optional stress extension (round-3 studies): one policy whose terminal-action rules are not isolated.
     * The event context (s*, r*) holds the only permitted delete. Insert rules are placed in m contexts (s_j, r*)
     * (including s*) and in x contexts (s*, r_k), each split into b disjoint level bands; every such context also
     * holds a read rule except (s*, r*), which holds the delete. A percentage of the background read rules, all in
     * contexts sharing neither s* nor r*, is given the insert action instead. Three exact constraints are declared
     * over the same policy, each with its own history attribute: binding (subject, resource), binding resource only,
     * and binding subject only. With stress_guard_level_min = v, every terminal pattern also requires level >= v.
     * Nothing in the other generation modes changes.
     */
    static Map<String,Object> generateStress(Config c, List<Context> contexts, int m, int x, int b, Integer vmin, int pct,
                                              Path root, Path configPath) throws Exception {
        if (c.cluster()) throw new IllegalArgumentException("stress datasets support the distributed layout only");
        if (m < 1 || m > c.subjects.size()) throw new IllegalArgumentException("stress_participant_subjects must be in 1..|subjects|");
        if (x < 0 || x > c.resources.size() - 1) throw new IllegalArgumentException("stress_cross_resources must be in 0..|resources|-1");
        if (b < 1 || b > 3) throw new IllegalArgumentException("stress_level_bands must be 1, 2, or 3");
        if (pct < 0 || pct > 100) throw new IllegalArgumentException("stress_shared_action_percent must be in 0..100");
        if (!c.levels.containsAll(List.of(0, 1, 2))) throw new IllegalArgumentException("stress bands require levels 0, 1, 2");
        if (vmin != null && c.levels.stream().noneMatch(v -> v >= vmin)) throw new IllegalArgumentException("empty guard level range");
        Context star = contexts.get(0);
        String sStar = star.subject, rStar = star.resource;
        List<Context> pool = contexts.stream().filter(k -> !k.subject.equals(sStar) && !k.resource.equals(rStar)).toList();
        List<String> otherSubjects = new ArrayList<>(c.subjects); otherSubjects.remove(sStar);
        Collections.shuffle(otherSubjects, new Random(c.seed + 1));
        List<String> otherResources = new ArrayList<>(c.resources); otherResources.remove(rStar);
        Collections.shuffle(otherResources, new Random(c.seed + 2));
        List<List<Atom>> bands = switch (b) {
            case 1 -> List.of(List.<Atom>of());
            case 2 -> List.of(List.of(new Atom(LEVEL,"le",1)), List.of(new Atom(LEVEL,"ge",2)));
            default -> List.of(List.of(new Atom(LEVEL,"le",0)), List.of(new Atom(LEVEL,"eq",1)), List.of(new Atom(LEVEL,"ge",2)));
        };
        long occupied = 2L * c.duplicates + 2L * c.subsets + 3L * c.unions + (1 + b) + (long) (m - 1 + x) * (b + 1);
        long filler = c.n - occupied;
        if (filler < 0) throw new IllegalArgumentException("not enough rule slots for the stress structure");
        if (c.duplicates + c.subsets + c.unions + filler > pool.size()) throw new IllegalArgumentException("stress pool too small");
        String datasetId = "n" + c.n + "-stress-m" + m + "-x" + x + "-b" + b + "-v" + (vmin == null ? "none" : vmin) + "-f" + pct;
        Path out = root.resolve(datasetId); Files.createDirectory(out);
        List<Unit> units = new ArrayList<>(); List<Object> motifs = new ArrayList<>();
        int contextIndex = 0;
        for (int i = 0; i < c.duplicates; i++) {
            Context ctx = pool.get(contextIndex++); String block = "dup-" + i;
            Unit anchor = add(units, block, ctx, "read", List.of(), "duplicate-anchor", block);
            Unit copy = add(units, block, ctx, "read", List.of(), "duplicate-copy", block);
            motifs.add(map("type", "duplicate", "anchor", anchor.id, "copy", copy.id));
        }
        for (int i = 0; i < c.subsets; i++) {
            Context ctx = pool.get(contextIndex++); String block = "subset-" + i;
            Unit anchor = add(units, block, ctx, "read", List.of(), "subset-anchor", block);
            Unit child = add(units, block, ctx, "read", List.of(new Atom(LEVEL,"eq",1)), "subset-child", block);
            motifs.add(map("type", "subset", "anchor", anchor.id, "child", child.id));
        }
        for (int i = 0; i < c.unions; i++) {
            Context ctx = pool.get(contextIndex++); String block = "union-" + i;
            Unit left = add(units, block, ctx, "read", List.of(new Atom(LEVEL,"le",1)), "union-left", block);
            Unit right = add(units, block, ctx, "read", List.of(new Atom(LEVEL,"ge",1)), "union-right", block);
            Unit child = add(units, block, ctx, "read", List.of(new Atom(LEVEL,"ge",0),new Atom(LEVEL,"le",2)), "union-child", block);
            motifs.add(map("type", "union", "peers", List.of(left.id,right.id), "child", child.id));
        }
        Unit prerequisite = add(units, "events", star, "delete", List.of(), "prerequisite", "events");
        for (List<Atom> band : bands) add(units, "events", star, "insert", band, "stress-insert", "events");
        for (int j = 0; j < m - 1; j++) {
            Context ctx = new Context(otherSubjects.get(j), rStar); String block = "res-" + j;
            for (List<Atom> band : bands) add(units, block, ctx, "insert", band, "stress-insert", block);
            add(units, block, ctx, "read", List.of(), "stress-read", block);
        }
        for (int j = 0; j < x; j++) {
            Context ctx = new Context(sStar, otherResources.get(j)); String block = "sub-" + j;
            for (List<Atom> band : bands) add(units, block, ctx, "insert", band, "stress-insert", block);
            add(units, block, ctx, "read", List.of(), "stress-read", block);
        }
        Random shared = new Random(c.seed + 3);
        for (long i = 0; i < filler; i++) {
            String block = "background-" + i;
            boolean insert = shared.nextInt(100) < pct;
            add(units, block, pool.get(contextIndex++), insert ? "insert" : "read", List.of(), insert ? "shared-action-background" : "background", block);
        }
        if (units.size() != c.n) throw new IllegalStateException("incorrect generated source count");
        String[] kinds = {"pair", "res", "sub"};
        List<Object> attributes = new ArrayList<>(List.of(
                attribute(SUBJECT,"user","categorical",c.subjects), attribute(RESOURCE,"object","categorical",c.resources),
                attribute(LEVEL,"environment","integer",c.levels), attribute(ACTION,"action","categorical",List.of("read","delete","insert"))));
        for (String kind : kinds) attributes.add(attribute(HISTORY + "_" + kind,"environment","boolean",List.of(false,true)));
        writeJson(out.resolve("schema.json"), map("action_id", ACTION, "attributes", attributes));
        writeXml(out.resolve("policy.xml"),datasetId,units);
        List<Object> rules = new ArrayList<>(), witnesses = new ArrayList<>();
        List<String> independentlyRedundant = new ArrayList<>(), canonicalRemove = new ArrayList<>();
        for (Unit u : units) {
            rules.add(map("source_rule_id",u.id,"policy_id",u.contextId,"subject",u.context.subject,"resource",u.context.resource,
                    "action",u.action,"atoms",u.atoms.stream().map(Atom::json).toList(),"role",u.role,"motif",u.motif));
            witnesses.add(map("source_rule_id",u.id,"request",stressRequest(c,u,null,false,kinds)));
            if (Set.of("duplicate-anchor","duplicate-copy","subset-child","union-child").contains(u.role)) independentlyRedundant.add(u.id);
            if (Set.of("duplicate-copy","subset-child","union-child").contains(u.role)) canonicalRemove.add(u.id);
        }
        writeJson(out.resolve("rule-witnesses.json"), witnesses);
        writeJson(out.resolve("semantic-model.json"), map("rules",rules,"motifs",motifs,
                "expected_independently_redundant_source_ids",independentlyRedundant,"canonical_removal_source_ids",canonicalRemove));
        Unit read = units.stream().filter(u -> u.action.equals("read")).findFirst().orElseThrow();
        List<String> scenarioFiles = new ArrayList<>();
        for (String kind : kinds) {
            String hist = HISTORY + "_" + kind;
            List<String> binding = switch (kind) { case "pair" -> List.of(SUBJECT, RESOURCE); case "res" -> List.of(RESOURCE); default -> List.of(SUBJECT); };
            List<Atom> bind = new ArrayList<>();
            if (binding.contains(SUBJECT)) bind.add(new Atom(SUBJECT,"eq",sStar));
            if (binding.contains(RESOURCE)) bind.add(new Atom(RESOURCE,"eq",rStar));
            List<Atom> terminalAtoms = new ArrayList<>(bind);
            if (vmin != null) terminalAtoms.add(new Atom(LEVEL,"ge",vmin));
            List<Unit> terminals = units.stream().filter(u -> u.action.equals("insert")
                    && (!binding.contains(SUBJECT) || u.context.subject.equals(sStar))
                    && (!binding.contains(RESOURCE) || u.context.resource.equals(rStar))
                    && c.levels.stream().anyMatch(v -> (vmin == null || v >= vmin) && u.atoms.stream().allMatch(a -> test(a, v)))).toList();
            Unit firstTerminal = terminals.stream().filter(u -> u.context.equals(star)).findFirst().orElse(terminals.getFirst());
            Map<String,Object> q1 = stressRequest(c,prerequisite,null,false,kinds);
            Map<String,Object> q2 = stressRequest(c,firstTerminal,vmin,false,kinds); q2.put(hist,true);
            Map<String,Object> terminalBefore = new LinkedHashMap<>(q2); terminalBefore.put(hist,false);
            Map<String,Object> readAfter = stressRequest(c,read,null,false,kinds); readAfter.put(hist,true);
            List<Object> mustAllow = new ArrayList<>(List.of(q1, terminalBefore, readAfter));
            if (vmin != null) {
                Integer below = c.levels.stream().filter(v -> v < vmin && firstTerminal.atoms.stream().allMatch(a -> test(a, v))).reduce((p, q) -> q).orElse(null);
                if (below != null) { Map<String,Object> under = new LinkedHashMap<>(q2); under.put(LEVEL, below); mustAllow.add(under); }
            }
            Map<String,Object> scenario = map("id","stress-"+kind,"family","insert-delete","exact",true,
                    "initial_monitor_state","cold","history_attribute_id",hist,"binding_attribute_ids",binding,
                    "observable_attribute_ids",List.of(SUBJECT,RESOURCE,LEVEL,ACTION),"requires_system_state",false,
                    "prerequisite",map("action","delete","predicates",bind.stream().map(Atom::json).toList()),
                    "terminal",map("action","insert","predicates",terminalAtoms.stream().map(Atom::json).toList()),
                    "prerequisite_source_id",prerequisite.id,"terminal_source_id",firstTerminal.id,"authorized_bad_trace",List.of(q1,q2),
                    "terminal_source_ids",terminals.stream().map(u -> u.id).toList(),"must_allow_decision_inputs",mustAllow,
                    "binding_kind",kind,"semantics","Delete then insert with binding " + binding + "; the only permitted delete is at (" + sStar + ", " + rStar + ").");
            String name = "scenario-" + kind + ".json"; writeJson(out.resolve(name), scenario); scenarioFiles.add(name);
        }
        Map<String,Object> hashes = new LinkedHashMap<>();
        for (String name : List.of("policy.xml","schema.json","rule-witnesses.json","semantic-model.json")) hashes.put(name,sha(out.resolve(name)));
        for (String name : scenarioFiles) hashes.put(name,sha(out.resolve(name)));
        Map<String,Object> stressConfig = map("participant_subjects",m,"cross_resources",x,"level_bands",b,
                "guard_level_min",vmin,"shared_action_percent",pct,"event_subject",sStar,"event_resource",rStar);
        Map<String,Object> manifest = map("generator","xacbench-paper-profile/1.1+stress","dataset_id",datasetId,
                "config",c.json(),"stress",stressConfig,"scenario_files",scenarioFiles,
                "generation_config_sha256",sha(configPath),"source_rule_count",units.size(),
                "expected_initial_occurrences",units.size(),"hashes",hashes,
                "count_definitions",map("duplicate_copies","extra copies; anchor and copy are independently redundant",
                    "subset_rules","narrow source rules","union_rules","source rules requiring at least two peers to cover them",
                    "stress","m*b + x*b insert rules around the event context; three exact constraints over one policy"));
        writeJson(out.resolve("manifest.json"),manifest);
        return map("id",datasetId,"directory",datasetId,"family","stress","instance",0,"manifest_sha256",sha(out.resolve("manifest.json")));
    }
    static Map<String,Object> stressRequest(Config c, Unit u, Integer vmin, boolean history, String[] kinds) {
        int level = c.levels.stream().filter(v -> (vmin == null || v >= vmin) && u.atoms.stream().filter(a -> a.attribute.equals(LEVEL)).allMatch(a -> test(a,v))).findFirst().orElseThrow();
        Map<String,Object> q = map(SUBJECT,u.context.subject, RESOURCE,u.context.resource, LEVEL,level, ACTION,u.action);
        for (String kind : kinds) q.put(HISTORY + "_" + kind, history);
        return q;
    }
    static String shortName(String family) {
        return family.equals("insert-delete") ? "ID" : family.equals("forbidden-transitive") ? "FT" : "PM";
    }
    static Map<String,Object> multiRequest(Config c, Unit u, boolean[] history, boolean hasFt, boolean hasPm) {
        int level = c.levels.stream().filter(v -> u.atoms.stream().filter(a -> a.attribute.equals(LEVEL)).allMatch(a -> test(a,v))).findFirst().orElseThrow();
        Map<String,Object> q = map(SUBJECT,u.context.subject, RESOURCE,u.context.resource, LEVEL,level, ACTION,u.action);
        for (int j = 0; j < history.length; j++) q.put(HISTORY + "_" + j, history[j]);
        if (hasFt) q.put(DESTINATION,"d0");
        if (hasPm) q.put(STATE,"protected");
        return q;
    }
    static void writeScenario(Config c,String family,int instance,Unit first,Unit second,List<Unit> units,Path out) throws Exception {
        List<Atom> binding = List.of(new Atom(SUBJECT,"eq",first.context.subject), new Atom(RESOURCE,"eq",first.context.resource));
        List<Atom> firstAtoms = new ArrayList<>(binding), secondAtoms = new ArrayList<>(binding);
        firstAtoms.addAll(first.atoms); secondAtoms.addAll(second.atoms);
        if (family.equals("protected-state-modification")) secondAtoms.add(new Atom(STATE,"eq","protected"));
        if (family.equals("forbidden-transitive")) firstAtoms.add(new Atom(DESTINATION,"eq","d0"));
        Map<String,Object> q1 = request(c,first,true,family), q2 = request(c,second,true,family); q2.put(HISTORY,true);
        Map<String,Object> terminalBefore = new LinkedHashMap<>(q2); terminalBefore.put(HISTORY,false);
        List<Object> mustAllow = new ArrayList<>(List.of(q1,terminalBefore));
        Unit read = units.stream().filter(u -> u.action.equals("read")).findFirst().orElse(null);
        if (read != null) { Map<String,Object> q = request(c,read,true,family);q.put(HISTORY,true);mustAllow.add(q); }
        if (family.equals("protected-state-modification")) { Map<String,Object> ordinary = new LinkedHashMap<>(q2);ordinary.put(STATE,"ordinary");mustAllow.add(ordinary); }
        List<String> observables = new ArrayList<>(List.of(SUBJECT,RESOURCE,LEVEL,ACTION));
        if (family.equals("forbidden-transitive")) observables.add(DESTINATION);
        if (family.equals("protected-state-modification")) observables.add(STATE);
        Map<String,Object> scenario = map("id",family+"-"+instance,"family",family,"exact",true,
                "initial_monitor_state","cold","history_attribute_id",HISTORY,"binding_attribute_ids",List.of(SUBJECT,RESOURCE),
                "observable_attribute_ids",observables,"requires_system_state",false,
                "prerequisite",map("action",first.action,"predicates",firstAtoms.stream().map(Atom::json).toList()),
                "terminal",map("action",second.action,"predicates",secondAtoms.stream().map(Atom::json).toList()),
                "prerequisite_source_id",first.id,"terminal_source_id",second.id,"authorized_bad_trace",List.of(q1,q2),
                "terminal_source_ids",units.stream().filter(u -> u.action.equals(second.action) && u.context.equals(second.context)).map(u -> u.id).toList(),
                "must_allow_decision_inputs",mustAllow,
                "semantics",family.equals("forbidden-transitive") ? "Ground path E1(subject,resource) then E2(resource,destination=d0); subject/resource remain observable binding fields." :
                    family.equals("protected-state-modification") ? "Protected visit then modification; resource_state is a request field, not independently mutable system state." :
                    "Delete then insert at the same ground subject/resource binding.");
        writeJson(out.resolve("scenario.json"),scenario);
    }

    static String category(String id) { return switch(id) {
        case SUBJECT -> "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
        case RESOURCE, DESTINATION, STATE -> "urn:oasis:names:tc:xacml:3.0:attribute-category:resource";
        case ACTION -> "urn:oasis:names:tc:xacml:3.0:attribute-category:action";
        default -> "urn:oasis:names:tc:xacml:3.0:attribute-category:environment"; }; }
    static String datatype(String id) { return id.equals(LEVEL) ? "integer" : "string"; }
    static void start(XMLStreamWriter w,String name,String...attrs) throws XMLStreamException {
        w.writeStartElement(name); for(int i=0;i<attrs.length;i+=2)w.writeAttribute(attrs[i],attrs[i+1]);
    }
    static void designator(XMLStreamWriter w,String id) throws XMLStreamException {
        start(w,"AttributeDesignator","AttributeId",id,"Category",category(id),"DataType",DT+datatype(id),"MustBePresent","true");w.writeEndElement();
    }
    static void literal(XMLStreamWriter w,String id,Object value) throws XMLStreamException {
        start(w,"AttributeValue","DataType",DT+datatype(id));w.writeCharacters(String.valueOf(value));w.writeEndElement();
    }
    static void target(XMLStreamWriter w,List<Atom> atoms) throws XMLStreamException {
        start(w,"Target"); if(!atoms.isEmpty()){start(w,"AnyOf");start(w,"AllOf");
            for(Atom a:atoms){ start(w,"Match","MatchId",FN+datatype(a.attribute)+"-equal");literal(w,a.attribute,a.value);designator(w,a.attribute);w.writeEndElement(); }
            w.writeEndElement();w.writeEndElement(); } w.writeEndElement();
    }
    static void comparison(XMLStreamWriter w,Atom a) throws XMLStreamException {
        String suffix=switch(a.op){case "eq"->"equal";case "le"->"less-than-or-equal";case "ge"->"greater-than-or-equal";default->throw new IllegalArgumentException();};
        start(w,"Apply","FunctionId",FN+datatype(a.attribute)+"-"+suffix);
        start(w,"Apply","FunctionId",FN+datatype(a.attribute)+"-one-and-only");designator(w,a.attribute);w.writeEndElement();
        literal(w,a.attribute,a.value);w.writeEndElement();
    }
    static void writeXml(Path path,String id,List<Unit> units) throws Exception {
        try(Writer out=Files.newBufferedWriter(path,StandardCharsets.UTF_8)){
            XMLStreamWriter w=XMLOutputFactory.newFactory().createXMLStreamWriter(out); w.writeStartDocument("UTF-8","1.0");
            start(w,"PolicySet","PolicySetId",id,"PolicyCombiningAlgId","urn:oasis:names:tc:xacml:1.0:policy-combining-algorithm:permit-overrides");w.writeDefaultNamespace(NS);
            target(w,List.of());
            Map<String,List<Unit>> groups=new LinkedHashMap<>();for(Unit u:units)groups.computeIfAbsent(u.contextId,k->new ArrayList<>()).add(u);
            for(var entry:groups.entrySet()){
                Unit first=entry.getValue().getFirst();start(w,"Policy","PolicyId",entry.getKey(),"RuleCombiningAlgId","urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:permit-overrides");
                target(w,List.of(new Atom(SUBJECT,"eq",first.context.subject),new Atom(RESOURCE,"eq",first.context.resource)));
                for(Unit u:entry.getValue()){
                    start(w,"Rule","RuleId",u.id,"Effect","Permit");target(w,List.of(new Atom(ACTION,"eq",u.action)));
                    if(!u.atoms.isEmpty()){start(w,"Condition");if(u.atoms.size()>1)start(w,"Apply","FunctionId",FN+"and");
                        for(Atom a:u.atoms)comparison(w,a);if(u.atoms.size()>1)w.writeEndElement();w.writeEndElement();}
                    w.writeEndElement();
                }w.writeEndElement();
            }w.writeEndElement();w.writeEndDocument();w.close();
        }
    }
    static Map<String,Object> map(Object...args){Map<String,Object> m=new LinkedHashMap<>();for(int i=0;i<args.length;i+=2)m.put((String)args[i],args[i+1]);return m;}
    static String json(Object o){
        if(o==null)return "null";if(o instanceof Number || o instanceof Boolean)return o.toString();
        if(o instanceof Map<?,?> m){List<String> p=new ArrayList<>();for(var e:m.entrySet())p.add(json(e.getKey().toString())+":"+json(e.getValue()));return "{"+String.join(",",p)+"}";}
        if(o instanceof Collection<?> c)return "["+String.join(",",c.stream().map(PaperDatasetGenerator::json).toList())+"]";
        StringBuilder b=new StringBuilder("\"");for(char ch:o.toString().toCharArray()){switch(ch){case '"'->b.append("\\\"");case '\\'->b.append("\\\\");case '\n'->b.append("\\n");case '\r'->b.append("\\r");case '\t'->b.append("\\t");default->{if(ch<32)b.append(String.format(Locale.ROOT,"\\u%04x",(int)ch));else b.append(ch);}}}return b.append('"').toString();
    }
    static void writeJson(Path path,Object object)throws IOException{Files.writeString(path,json(object)+"\n",StandardCharsets.UTF_8);}
    static String sha(Path path)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)));}
}
