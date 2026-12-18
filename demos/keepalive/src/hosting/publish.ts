import {
  publish,
  publisher,
  type ServiceCertificateSource,
  type PublicationDiagnosticObserver,
} from "@madebyentropy/tnl/browser";
import type * as z from "zod/mini";
import { parseHost } from "../peers/host.ts";
import type { hostingConfig } from "../enrollment.ts";

export async function startPublisher(
  config: z.infer<typeof hostingConfig>,
  authorize: (registration: string, signal: AbortSignal) => Promise<string>,
  handler: (request: Request) => Promise<Response>,
  signal: AbortSignal,
  certificate?: ServiceCertificateSource,
  onDiagnostic?: PublicationDiagnosticObserver,
) {
  const owner = await publisher({
    project: config.project,
    environment: "prod",
    reference: config.reference,
    controlUrl: config.controlURL,
    authorize,
    signal,
  });
  try {
    const publication = await publish(owner, "production", handler, {
      ...(certificate === undefined ? {} : { certificate }),
      signal,
      ...(onDiagnostic === undefined ? {} : { onDiagnostic }),
    });
    const host = parseHost({
      origin: publication.publisherURL,
      publisherID: owner.publisherIdentityID,
      runID: publication.run?.serviceRunID,
      runNumber: publication.run?.runNumber,
    });
    if (host === undefined) throw new Error("The publication has no host address.");
    return {
      host,
      exportCertificate: () => publication.exportCertificate(),
      close: () => owner.close(),
      wait: () => publication.wait(),
    };
  } catch (error) {
    try {
      await owner.close();
    } catch (cleanup) {
      throw new AggregateError([error, cleanup], "Could not stop after startup failed.");
    }
    throw error;
  }
}
