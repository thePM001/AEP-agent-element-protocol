// SPDX-License-Identifier: Apache-2.0
// Persistent local CPU inference worker backed by ik-llama-avx2 (0.00 USD).
// Loads a local GGUF model once into RAM and serves newline-delimited JSON
// completion requests with exact token counts and millisecond wall timings.

#include "llama.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

static std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

static bool extract_json_string(const std::string &line, const std::string &key, std::string &out) {
    std::string needle = "\"" + key + "\":\"";
    size_t pos = line.find(needle);
    if (pos == std::string::npos) return false;
    pos += needle.size();
    out.clear();
    while (pos < line.size()) {
        char c = line[pos++];
        if (c == '"') return true;
        if (c == '\\' && pos < line.size()) {
            char e = line[pos++];
            switch (e) {
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case 'u':
                    if (pos + 4 <= line.size()) {
                        unsigned int cp = 0;
                        std::sscanf(line.substr(pos, 4).c_str(), "%x", &cp);
                        if (cp < 0x80) out.push_back(static_cast<char>(cp));
                        else out.push_back(' ');
                        pos += 4;
                    }
                    break;
                default: out.push_back(e); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

static int extract_json_int(const std::string &line, const std::string &key, int fallback) {
    std::string needle = "\"" + key + "\":";
    size_t pos = line.find(needle);
    if (pos == std::string::npos) return fallback;
    pos += needle.size();
    while (pos < line.size() && line[pos] == ' ') ++pos;
    return std::atoi(line.c_str() + pos);
}

static void silent_log_cb(enum ggml_log_level, const char *, void *) {}

int main(int argc, char **argv) {
    std::string model_path;
    int n_threads = 8;
    int n_ctx = 4096;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "-m" && i + 1 < argc) model_path = argv[++i];
        else if (a == "-t" && i + 1 < argc) n_threads = std::atoi(argv[++i]);
        else if (a == "-c" && i + 1 < argc) n_ctx = std::atoi(argv[++i]);
    }
    if (model_path.empty()) {
        std::fprintf(stderr, "usage: ik-llama-worker -m <gguf> [-t threads] [-c ctx]\n");
        return 2;
    }

    llama_log_set(silent_log_cb, nullptr);
    llama_backend_init();

    auto mparams = llama_model_default_params();
    mparams.n_gpu_layers = 0;
    llama_model *model = llama_model_load_from_file(model_path.c_str(), mparams);
    if (!model) {
        std::fprintf(stderr, "failed to load model: %s\n", model_path.c_str());
        return 3;
    }

    auto cparams = llama_context_default_params();
    cparams.n_ctx = static_cast<uint32_t>(n_ctx);
    cparams.n_batch = 1024;
    cparams.n_ubatch = 512;
    cparams.n_threads = n_threads;
    cparams.n_threads_batch = n_threads;
    llama_context *ctx = llama_init_from_model(model, cparams);
    if (!ctx) {
        std::fprintf(stderr, "failed to init context\n");
        llama_free_model(model);
        return 4;
    }

    const int32_t n_vocab = llama_n_vocab(model);
    std::cout << "{\"status\":\"ready\",\"n_ctx\":" << n_ctx << ",\"n_threads\":" << n_threads << "}" << std::endl;

    std::string line;
    std::vector<llama_token> tokens;
    tokens.reserve(static_cast<size_t>(n_ctx));
    llama_batch batch = llama_batch_init(1024, 0, 1);

    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        std::string prompt;
        if (!extract_json_string(line, "prompt", prompt)) {
            std::cout << "{\"error\":\"missing_prompt\",\"ok\":false}" << std::endl;
            continue;
        }
        int max_tokens = extract_json_int(line, "max_tokens", 128);
        if (max_tokens < 1) max_tokens = 1;
        if (max_tokens > 512) max_tokens = 512;

        auto t0 = std::chrono::steady_clock::now();
        tokens.resize(static_cast<size_t>(n_ctx));
        int n_prompt = llama_tokenize(
            model, prompt.c_str(), static_cast<int32_t>(prompt.size()),
            tokens.data(), n_ctx - max_tokens - 8, true, true);
        if (n_prompt < 0) {
            std::cout << "{\"error\":\"tokenize_failed\",\"ok\":false}" << std::endl;
            continue;
        }
        tokens.resize(static_cast<size_t>(n_prompt));

        llama_kv_cache_clear(ctx);

        bool decode_ok = true;
        int32_t pos = 0;
        while (pos < n_prompt) {
            int32_t chunk = std::min<int32_t>(512, n_prompt - pos);
            batch.n_tokens = chunk;
            for (int32_t i = 0; i < chunk; ++i) {
                batch.token[i] = tokens[static_cast<size_t>(pos + i)];
                batch.pos[i] = pos + i;
                batch.n_seq_id[i] = 1;
                batch.seq_id[i][0] = 0;
                batch.logits[i] = (pos + i == n_prompt - 1) ? 1 : 0;
            }
            if (llama_decode(ctx, batch) != 0) {
                decode_ok = false;
                break;
            }
            pos += chunk;
        }
        auto t_prompt = std::chrono::steady_clock::now();

        std::string output;
        int n_gen = 0;
        if (decode_ok) {
            int32_t cur_pos = n_prompt;
            for (int step = 0; step < max_tokens && cur_pos < n_ctx - 1; ++step) {
                const float *logits = llama_get_logits_ith(ctx, -1);
                if (!logits) break;
                llama_token best = 0;
                float best_val = logits[0];
                for (int32_t v = 1; v < n_vocab; ++v) {
                    if (logits[v] > best_val) {
                        best_val = logits[v];
                        best = v;
                    }
                }
                if (llama_token_is_eog(model, best)) break;

                char piece[256];
                int n_piece = llama_token_to_piece(model, best, piece, sizeof(piece) - 1, 0, true);
                if (n_piece > 0) {
                    output.append(piece, static_cast<size_t>(n_piece));
                }
                ++n_gen;

                if (output.find("</tool_call>") != std::string::npos ||
                    output.find("<|im_end|>") != std::string::npos) {
                    break;
                }

                batch.n_tokens = 1;
                batch.token[0] = best;
                batch.pos[0] = cur_pos++;
                batch.n_seq_id[0] = 1;
                batch.seq_id[0][0] = 0;
                batch.logits[0] = 1;
                if (llama_decode(ctx, batch) != 0) break;
            }
        }
        auto t_end = std::chrono::steady_clock::now();

        double prompt_ms = std::chrono::duration<double, std::milli>(t_prompt - t0).count();
        double eval_ms = std::chrono::duration<double, std::milli>(t_end - t_prompt).count();
        double total_ms = std::chrono::duration<double, std::milli>(t_end - t0).count();

        std::cout << "{\"text\":\"" << json_escape(output)
                  << "\",\"prompt_tokens\":" << n_prompt
                  << ",\"completion_tokens\":" << n_gen
                  << ",\"prompt_eval_ms\":" << prompt_ms
                  << ",\"eval_ms\":" << eval_ms
                  << ",\"total_ms\":" << total_ms
                  << ",\"ok\":" << (decode_ok ? "true" : "false")
                  << "}" << std::endl;
    }

    llama_batch_free(batch);
    llama_free(ctx);
    llama_free_model(model);
    llama_backend_free();
    return 0;
}
