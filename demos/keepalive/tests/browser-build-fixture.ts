export const wasmBuildPrefix = Buffer.from("3077af0c9274080241e1c107e6d618e6", "hex");
export function wasmBuildFixture(revision: string, settings = "") {
  return Buffer.concat([
    Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]),
    wasmBuildPrefix,
    Buffer.from(
      "path\tgithub.com/madebyentropy/tnl/packages/ts/wasm\n" +
        "build\tGOOS=js\nbuild\tGOARCH=wasm\nbuild\t-tags=tnlsdk,tnlpublisher\n" +
        `build\tvcs=git\nbuild\tvcs.revision=${revision}\nbuild\tvcs.modified=false\n${settings}`,
    ),
    Buffer.from("f932433186182072008242104116d8f2", "hex"),
  ]);
}
