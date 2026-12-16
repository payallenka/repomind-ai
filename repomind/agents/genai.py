"""AI and GenAI engineering agent.

Covers four sub-domains, each assessed only when the classifier found the
matching trait: RAG, multi-agent systems, LLM engineering and core ML.
"""

from __future__ import annotations

import ast
import re

from ..classifier import SIGNALS, import_pattern
from ..intelligence import SourceFile
from ..models import AgentResult, Kind, Severity
from .base import Agent, AuditContext, call_name

AI_DEPS = SIGNALS["genai"][0] | SIGNALS["rag"][0] | SIGNALS["multi_agent"][0]

PROVIDERS = {"openai": "OpenAI", "anthropic": "Anthropic", "google-generativeai": "Gemini", "google-genai": "Gemini",
             "cohere": "Cohere", "mistralai": "Mistral", "groq": "Groq", "ollama": "Ollama", "litellm": "LiteLLM",
             "transformers": "Hugging Face", "vllm": "vLLM", "@anthropic-ai/sdk": "Anthropic"}

# Agent code in use, as opposed to a framework that is only listed as a dependency.
AGENT_CODE = (r"(?m)^\s*(from|import)\s+(langgraph|crewai|autogen\w*|ag2|smolagents|agents|pydantic_ai|agno|letta|camel)\b"
              r"|@langchain/langgraph|@openai/agents|\b(StateGraph|AgentExecutor|create_react_agent)\b|\bCrew\(")


class GenAIAgent(Agent):
    name = "genai"
    category = "ai_engineering"
    llm_focus = ("Review the AI system: prompt construction and robustness, whether untrusted input (user text, "
                 "retrieved documents, tool output) can override instructions, grounding of answers in retrieved "
                 "evidence, chunking/retrieval choices, agent loop termination and failure handling, and ML data "
                 "leakage. Cite the exact code.")
    llm_queries = ["prompt system message template", "retriever chunk embed vector search top_k rerank",
                   "agent graph node tool loop max_iterations", "train_test_split fit scaler evaluate metric"]
    llm_parameters = ["prompt_engineering", "rag_grounding", "prompt_injection"]

    def analyse(self, ctx: AuditContext, res: AgentResult) -> None:
        t = ctx.traits
        idx, deps = ctx.idx, ctx.repo.all_dependencies
        # Keyword checks read only the files that use an AI library: "retry", "cost" or "approval"
        # elsewhere in a large repository says nothing about how its AI code behaves.
        ai_files = _ai_files(ctx)
        res.facts["ai_files"] = [f.path for f in ai_files[:40]]

        def search(rx: str, limit: int = 50) -> list[tuple[str, int, str]]:
            out: list[tuple[str, int, str]] = []
            pattern = re.compile(rx)
            for f in ai_files:
                if pattern.search(f.text):
                    out += [(f.path, i, line.strip()[:240]) for i, line in enumerate(f.lines, 1) if pattern.search(line)]
                    if len(out) >= limit:
                        break
            return out[:limit]

        def H(rx: str) -> bool:
            return any(re.search(rx, f.text) for f in ai_files)

        if "rag" in t:
            chunk = search(r"chunk_size|chunk_overlap|chunkSize|TextSplitter|SentenceSplitter|split_text|chunk", limit=5)
            semantic = H(r"SemanticChunker|SemanticSplitter|MarkdownHeader|RecursiveCharacterTextSplitter|by_title|structur")
            res.assess("rag_chunking", (85 if semantic else 65) if chunk else 30,
                       ("Structure/semantic-aware chunking" if semantic else "Fixed-size chunking") if chunk else "No explicit chunking strategy found.")
            emb = search(r"(text-embedding-[\w-]+|all-MiniLM[\w-]*|bge-[\w-]+|e5-[\w-]+|voyage-[\w-]+|nomic-embed[\w-]*|embed-[\w-]+-v\d|gte-[\w-]+)", limit=3)
            res.assess("rag_embeddings", 75 if emb else 50, f"Embedding model: {emb[0][2][:80] if emb else 'implicit library default'}.")
            index_cfg = H(r"hnsw|ivf|metric\s*=|distance\s*=|index_params|ef_construction|nlist|cosine|dot_product")
            res.assess("rag_vector_index", 80 if index_cfg else 55, "Index configuration explicit." if index_cfg else "Vector index uses library defaults.")
            hybrid = H(r"bm25|BM25|hybrid|sparse|EnsembleRetriever|keyword.*vector|alpha\s*=")
            res.assess("rag_retrieval", 88 if hybrid else 60, "Hybrid (dense + sparse) retrieval." if hybrid else "Dense-only retrieval.")
            if not hybrid:
                res.find("rag_retrieval", "Dense-only retrieval", Severity.low,
                         "Pure vector search misses exact identifiers, codes and rare terms.",
                         "Add BM25/sparse retrieval and fuse results (reciprocal rank fusion), then measure recall.",
                         kind=Kind.absence, confidence=0.6)
            rerank = H(r"rerank|cross.?encoder|CrossEncoder|ColBERT|cohere.*rerank|FlashRank")
            res.assess("rag_reranking", 88 if rerank else 40, "Reranking stage present." if rerank else "No reranking stage.")
            ground = H(r"citation|cite|source_documents|sources|\[\d+\]|grounded|only (use|answer).*context|according to the context")
            res.assess("rag_grounding", 75 if ground else 40, "Answers carry sources/citations." if ground else "No grounding or citation mechanism found.")
            ev = H(r"ragas|trulens|deepeval|recall@|recall_at|mrr|ndcg|hit_rate|faithfulness|answer_relevancy|context_precision")
            res.assess("rag_evaluation", 90 if ev else 25, "Retrieval/answer evaluation found." if ev else "No retrieval evaluation (Recall@K, MRR, faithfulness).")
            if not ev:
                res.find("rag_evaluation", "RAG pipeline has no evaluation", Severity.medium,
                         "Without a labelled set and metrics (Recall@K, MRR, faithfulness), retrieval changes cannot be shown to help.",
                         "Build a small golden question set and track Recall@K and faithfulness in CI.", kind=Kind.absence, confidence=0.8)

        if "multi_agent" in t:
            frameworks = sorted(deps & {"langgraph", "crewai", "autogen", "pyautogen", "ag2", "smolagents", "openai-agents", "pydantic-ai", "agno"})
            dynamic = H(r"add_conditional_edges|Command\(|Send\(|router|supervisor|handoff|Process\.hierarchical")
            parallel = H(r"asyncio\.gather|Send\(|parallel|ThreadPoolExecutor|Promise\.all")
            res.assess("agent_orchestration", 55 + (15 if frameworks else 0) + (15 if dynamic else 0) + (10 if parallel else 0),
                       f"Framework: {', '.join(frameworks) or 'custom'}; dynamic routing {'yes' if dynamic else 'no'}; parallel {'yes' if parallel else 'no'}.")
            term = search(r"recursion_limit|recursionLimit|max_iter(ation)?s?|max_turns|max_steps|max_rounds|max_consecutive_auto_reply|stop_condition|termination", limit=3)
            if term:
                res.assess("agent_termination", 88, "Loop limits configured.")
            elif H(AGENT_CODE):
                # LangGraph (recursion_limit 25), AgentExecutor (max_iterations 15), CrewAI (max_iter) and AutoGen all stop
                # a runaway loop by default, so a missing explicit limit is a tuning gap, not an unbounded loop.
                res.assess("agent_termination", 65, "No explicit limit; the agent framework's default step limit applies.")
            else:
                res.assess("agent_termination", None, "An agent framework is declared as a dependency, but no agent code was found.")
            rec = H(r"retry|fallback|except .*Error|on_error|RetryPolicy|with_fallbacks|max_retries")
            res.assess("agent_recovery", 80 if rec else 35, "Retries/fallbacks around agent steps." if rec else "No failed-agent recovery.")
            mem = H(r"checkpointer|MemorySaver|SqliteSaver|PostgresSaver|memory\s*=|ConversationBuffer|state\[|TypedDict")
            res.assess("agent_memory", 80 if mem else 45, "Explicit shared state / checkpointing." if mem else "Implicit state only.")
            hitl = H(r"interrupt\(|interrupt_before|human_input|human_in_the_loop|approval|input\(\s*['\"]")
            res.assess("human_in_loop", 85 if hitl else 45, "Human approval points present." if hitl else "No human-in-the-loop checkpoints.")

        if "genai" in t:
            calls = ctx.llm_calls
            res.facts["llm_call_sites"] = [f"{c.file}:{c.line} {c.name}" for c in calls[:30]]
            providers = sorted({v for k, v in PROVIDERS.items() if k in deps})
            res.facts["providers"] = providers
            structured = H(r"response_format|output_config|json_schema|with_structured_output|messages\.parse|instructor|"
                           r"PydanticOutputParser|output_parser|tool_choice|strict\s*[:=]\s*True|zodResponseFormat")
            json_loads_llm = [hit for hit in search(r"json\.loads\(.*(content|text|response|completion)", limit=5)
                              if not re.search(r"read_text\(|\.read\(\)", hit[2])]
            res.assess("structured_outputs", 88 if structured else (45 if json_loads_llm else 55),
                       "Schema-constrained outputs." if structured else ("Model output parsed with json.loads without a schema." if json_loads_llm else "Free-text outputs."))
            for f, ln, _ in ([] if structured else json_loads_llm[:2]):
                res.find("structured_outputs", "Model output parsed as JSON without schema enforcement", Severity.medium,
                         "Free-form model text can be invalid JSON or miss fields, causing runtime errors.",
                         "Use the provider's structured output / JSON schema mode and validate with Pydantic or Zod.",
                         [ctx.ev(f, ln)], confidence=0.8)
            models = sorted({m.group(0) for _, _, line in search(r"(gpt-[\w.-]+|claude-[\w.-]+|gemini-[\w.-]+|o\d-[\w-]+|llama[\w.-]*|mistral-[\w.-]+)", limit=60)
                             for m in re.finditer(r"(gpt-[\w.-]+|claude-[\w.-]+|gemini-[\w.-]+|o\d-[\w-]+|llama[\w.-]*|mistral-[\w.-]+)", line)})
            res.facts["models"] = models[:12]
            hardcoded = search(r"model\s*=\s*['\"](gpt|claude|gemini)", limit=20)
            configurable = H(r"(MODEL|model_name|LLM_MODEL)\s*[:=]\s*(os\.(environ|getenv)|settings\.|config\.)|getenv\(['\"]\w*MODEL")
            res.assess("model_routing", 85 if len(models) > 1 and configurable else 70 if (len(models) > 1 or configurable) else 50,
                       f"Models referenced: {', '.join(models[:5]) or 'none explicit'}; configurable: {'yes' if configurable else 'no'}; "
                       f"{len(hardcoded)} hard-coded model names.")
            budgets = H(r"max_tokens|max_output_tokens|max_new_tokens|maxTokens|count_tokens|tiktoken|truncate|token_budget")
            res.assess("token_budgets", 80 if budgets else 35, "Output limits / token counting present." if budgets else "No token budgets or context limits.")
            prompts_files = [p for p in list(idx.files) + list(idx.configs) if re.search(r"prompt", p, re.I)]
            templating = H(r"PromptTemplate|ChatPromptTemplate|jinja|\.format\(|system_prompt|SYSTEM_PROMPT")
            res.assess("prompt_engineering", 75 if prompts_files else (60 if templating else 45),
                       f"{len(prompts_files)} dedicated prompt files; templating {'used' if templating else 'not found'}.", source="static")
            injection_guard = H(r"untrusted|prompt.?injection|sanitiz|guardrail|nemo|rebuff|llm.?guard|lakera|<user_input>|<document>|delimit")
            user_in_prompt = _user_input_in_prompt(ctx)
            ctx.publish("user_input_in_prompt", user_in_prompt)
            res.assess("prompt_injection", 85 if injection_guard else (35 if user_in_prompt else 55),
                       "Injection defences found." if injection_guard else f"{len(user_in_prompt)} places interpolate request data straight into prompts.")
            obs = sorted(deps & {"langsmith", "langfuse", "helicone", "arize-phoenix", "opentelemetry-api", "opentelemetry-sdk",
                                 "openllmetry", "traceloop-sdk", "weave", "wandb", "mlflow", "promptlayer", "logfire"})
            usage_logged = H(r"usage\.(input|output|prompt|completion)_tokens|total_tokens|cost")
            res.assess("llm_observability", 88 if obs else (60 if usage_logged else 30),
                       f"Tracing: {', '.join(obs) or 'none'}; token usage {'recorded' if usage_logged else 'not recorded'}.")
            evals = H(r"ragas|deepeval|promptfoo|openai\.evals|evals?/|golden|llm.?as.?a.?judge|assert.*(similar|score)|eval_dataset|benchmark")
            llm_tests = [f for f in ai_files if f.is_test]
            res.assess("llm_evaluation", 88 if evals else (60 if llm_tests else 25),
                       "Evaluation pipeline present." if evals else f"{len(llm_tests)} tests touch LLM code; no regression eval set.")
            if not evals:
                res.find("llm_evaluation", "No LLM evaluation / regression suite", Severity.medium,
                         "Prompt or model changes cannot be checked for quality regressions.",
                         "Keep a versioned eval set with graded expectations and run it in CI on prompt/model changes.",
                         kind=Kind.absence, confidence=0.75)

        if "core_ml" in t:
            leaks = _data_leakage(ctx)
            for path, ln, what in leaks[:4]:
                res.find("ml_data_leakage", f"Possible data leakage: {what}", Severity.high,
                         "A preprocessing step is fitted on data before the train/test split, so test information leaks into training.",
                         "Split first, then fit transformers only on the training set (use a Pipeline).",
                         [ctx.ev(path, ln)], confidence=0.7)
            split = H(r"train_test_split|KFold|StratifiedKFold|TimeSeriesSplit|random_split|validation_split|val_loader")
            res.assess("ml_data_leakage", (85 if split else 40) - 20 * min(2, len(leaks)),
                       f"Train/test separation {'present' if split else 'not found'}; {len(leaks)} fit-before-split patterns.")
            for path, ln in _unseeded_splits(ctx)[:4]:
                res.find("ml_reproducibility", "Train/test split is not seeded", Severity.low,
                         "`train_test_split` runs without random_state, so every run evaluates on different rows and scores are not comparable.",
                         "Pass a fixed random_state.", [ctx.ev(path, ln)], confidence=0.8)
            seeds = H(r"random_state\s*=|seed\(|manual_seed|set_seed|PYTHONHASHSEED|seed_everything")
            cfgs = H(r"hydra|omegaconf|config\.ya?ml|dvc|params\.ya?ml")
            res.assess("ml_reproducibility", 40 + (30 if seeds else 0) + (25 if cfgs else 0),
                       f"Seeds {'fixed' if seeds else 'not fixed'}; config/data versioning {'present' if cfgs else 'absent'}.")
            track = sorted(deps & {"mlflow", "wandb", "neptune-client", "comet-ml", "clearml", "tensorboard", "dvc", "aim"})
            res.assess("ml_experiment_tracking", 88 if track else 30, f"Tracking: {', '.join(track) or 'none'}.")
            metrics = H(r"f1_score|roc_auc|precision_score|recall_score|mean_squared_error|accuracy_score|classification_report|confusion_matrix|cross_val_score")
            baseline = H(r"baseline|DummyClassifier|DummyRegressor")
            res.assess("ml_evaluation", 45 + (30 if metrics else 0) + (20 if baseline else 0),
                       f"Task metrics {'used' if metrics else 'not found'}; baseline comparison {'present' if baseline else 'absent'}.")


def _ai_files(ctx: AuditContext) -> list[SourceFile]:
    """Source files (tests included) that import an AI library or call a model API."""
    used = [d for d in sorted(AI_DEPS & ctx.repo.all_dependencies)]
    rx = re.compile("|".join([f"(?:{import_pattern(d).removeprefix('(?m)')})" for d in used] + [f"(?:{SIGNALS['genai'][1]})", f"(?:{AGENT_CODE.removeprefix('(?m)')})"]), re.M)
    return [f for f in ctx.idx.files.values() if not f.is_generated and not f.is_example and rx.search(f.text)]


def _user_input_in_prompt(ctx: AuditContext) -> list[tuple[str, int]]:
    """f-strings that mix request data into text that is sent to a model in the same function."""
    out: list[tuple[str, int]] = []
    llm_lines = {(c.file, c.function) for c in ctx.llm_calls}
    for r in ctx.routes:
        if r.node is None:
            continue
        params = {a.arg for a in r.node.args.args}
        for node in ast.walk(r.node):
            if isinstance(node, ast.JoinedStr):
                names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} | \
                        {n.value.id for n in ast.walk(node) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)}
                if names & params and ((r.file, r.handler) in llm_lines or any(
                        isinstance(c, ast.Call) and call_name(c).rsplit(".", 1)[-1] in ctx.llm_functions for c in ast.walk(r.node))):
                    out.append((r.file, node.lineno))
    return out


def _data_leakage(ctx: AuditContext) -> list[tuple[str, int, str]]:
    out = []
    for path, tree in ctx.idx.py_ast.items():
        for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.Module))]:
            body = fn.body
            split_line = None
            fits: list[tuple[int, str]] = []
            for stmt in body:
                if isinstance(fn, ast.Module) and isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                for c in ast.walk(stmt):
                    if isinstance(c, ast.Call):
                        nm = call_name(c)
                        if nm.endswith("train_test_split") and split_line is None:
                            split_line = c.lineno
                        elif re.search(r"(scaler|encoder|vectori[sz]er|imputer|pca|normali[sz]er|tfidf)\w*\.fit(_transform)?$", nm, re.I):
                            fits.append((c.lineno, nm))
            if split_line:
                for ln, nm in fits:
                    if ln < split_line:
                        out.append((path, ln, f"`{nm}` before train_test_split"))
    return out


def _unseeded_splits(ctx: AuditContext) -> list[tuple[str, int]]:
    """train_test_split calls that shuffle without a seed, in production code."""
    out = []
    for path, tree in ctx.idx.py_ast.items():
        if ctx.idx.files[path].non_production:
            continue
        if re.search(r"np\.random\.seed\(|numpy\.random\.seed\(", ctx.idx.files[path].text):
            continue  # scikit-learn falls back to NumPy's global seed
        for c in ast.walk(tree):
            if not (isinstance(c, ast.Call) and call_name(c).endswith("train_test_split")):
                continue
            kw = {k.arg: k.value for k in c.keywords}  # the key None stands for **kwargs, which may carry the seed
            unshuffled = isinstance(kw.get("shuffle"), ast.Constant) and kw["shuffle"].value is False
            if "random_state" not in kw and None not in kw and not unshuffled:
                out.append((path, c.lineno))
    return out
