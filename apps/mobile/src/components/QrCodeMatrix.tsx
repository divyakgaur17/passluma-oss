import { useMemo } from "react";
import { StyleSheet, View } from "react-native";
import { encodeQrMatrix } from "../lib/qr-matrix";

/**
 * Pure React Native crisp QR Code renderer with a standard 4-module quiet zone.
 * Zero native SVG/Canvas dependencies.
 */
export function QrCodeMatrix({
  value,
  size = 220,
}: {
  value: string;
  size?: number;
}) {
  const matrix = useMemo(() => {
    try {
      return encodeQrMatrix(value);
    } catch {
      return null;
    }
  }, [value]);

  if (!matrix) return null;

  const quietModules = 2;
  const totalModules = matrix.size + quietModules * 2;
  const moduleSize = Math.floor(size / totalModules);
  const innerSize = moduleSize * matrix.size;
  const padding = moduleSize * quietModules;

  return (
    <View
      accessible
      accessibilityLabel="Device pairing QR code"
      style={[
        styles.frame,
        {
          padding,
          width: innerSize + padding * 2,
          height: innerSize + padding * 2,
        },
      ]}
    >
      <View style={{ width: innerSize, height: innerSize }}>
        {matrix.modules.map((row, r) => (
          <View key={r} style={styles.row}>
            {row.map((dark, c) => (
              <View
                key={c}
                style={{
                  width: moduleSize,
                  height: moduleSize,
                  backgroundColor: dark ? "#0B0E11" : "#FFFFFF",
                }}
              />
            ))}
          </View>
        ))}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  frame: {
    backgroundColor: "#FFFFFF",
    borderRadius: 18,
    alignItems: "center",
    justifyContent: "center",
    alignSelf: "center",
  },
  row: {
    flexDirection: "row",
  },
});
