import {
  BaseResolver,
  lintDocument,
  loadConfig,
  makeDocumentFromString,
} from "@redocly/openapi-core";
import { basename, join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { ContractGraph, repositoryGraph, root } from "./api-contracts.ts";

class BundleResolver extends BaseResolver {
  override async loadExternalRef(reference: string): Promise<never> {
    throw new Error(`OpenAPI reference is outside the contract bundles: ${reference}`);
  }
}

export async function lintContracts(graph: ContractGraph) {
  // fragments use authored aliases and overrides; lint the assembled documents
  // consumed by generators and publication, keeping cross-contract references.
  const documents = Object.keys(graph.entries).map((owner) =>
    makeDocumentFromString(
      JSON.stringify(graph.bundle(owner), null, 2),
      join(root, "contracts", `${owner}.yaml`),
    ),
  );
  const resolver = new BundleResolver();
  for (const document of documents)
    resolver.cache.set(document.source.absoluteRef, Promise.resolve(document));
  const config = await loadConfig({
    configPath: join(root, "contracts/redocly.yaml"),
  });
  const results = await Promise.all(
    documents.map((document) => lintDocument({ document, config, externalRefResolver: resolver })),
  );
  const unused = config.getUnusedRules().rules;
  if (unused.length) throw new Error(`unknown OpenAPI lint rules: ${unused.join(", ")}`);
  return results.flat();
}

async function main(): Promise<void> {
  const graph = await repositoryGraph();
  const problems = await lintContracts(graph);
  if (problems.length) {
    for (const problem of problems) {
      for (const location of problem.location) {
        const owner = basename(location.source.absoluteRef, ".yaml");
        const source = graph.entries[owner] ?? location.source.absoluteRef;
        console.error(
          `${relative(root, source)} (assembled)${location.pointer ?? ""}: ${problem.ruleId}: ${problem.message}`,
        );
      }
    }
    process.exitCode = 1;
  } else {
    console.log(`${Object.keys(graph.entries).length} OpenAPI contracts pass validation and lint.`);
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url)
  await main();
