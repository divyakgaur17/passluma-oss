import { Ionicons } from "@expo/vector-icons";
import { CameraView, useCameraPermissions, type CameraType } from "expo-camera";
import { useEffect, useRef, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  Image,
  Modal,
  Pressable,
  StyleSheet,
  Text,
  View,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";

type Props = {
  visible: boolean;
  mode: "photo" | "scan";
  onClose: () => void;
  onCapture: (uri: string, mode: "photo" | "scan") => void;
};

export function CameraAttachmentModal({
  visible,
  mode,
  onClose,
  onCapture,
}: Props) {
  const [permission, requestPermission] = useCameraPermissions();
  const [facing, setFacing] = useState<CameraType>("back");
  const [flash, setFlash] = useState<"off" | "on">("off");
  const [capturing, setCapturing] = useState(false);
  const [previewUri, setPreviewUri] = useState<string | null>(null);
  const cameraRef = useRef<CameraView>(null);

  useEffect(() => {
    if (!visible) {
      setPreviewUri(null);
      setCapturing(false);
      return;
    }
    if (!permission?.granted && permission?.canAskAgain !== false) {
      void requestPermission();
    }
  }, [visible, permission?.granted, permission?.canAskAgain, requestPermission]);

  const handleShutter = async () => {
    if (capturing || !cameraRef.current) return;
    setCapturing(true);
    try {
      const pic = await cameraRef.current.takePictureAsync({
        quality: mode === "scan" ? 0.92 : 0.85,
        skipProcessing: false,
      });
      if (pic?.uri) {
        setPreviewUri(pic.uri);
      }
    } catch (err) {
      Alert.alert(
        "Camera error",
        err instanceof Error ? err.message : "Could not capture photo.",
      );
    } finally {
      setCapturing(false);
    }
  };

  return (
    <Modal
      visible={visible}
      animationType="slide"
      presentationStyle="fullScreen"
      onRequestClose={onClose}
    >
      <View style={styles.root}>
        {previewUri ? (
          <SafeAreaView edges={["top", "bottom"]} style={styles.previewRoot}>
            <Image
              source={{ uri: previewUri }}
              style={styles.previewImage}
              resizeMode="contain"
            />
            <View style={styles.previewBar}>
              <Pressable
                accessibilityRole="button"
                onPress={() => setPreviewUri(null)}
                style={styles.previewBtn}
              >
                <Text style={styles.previewBtnText}>Retake</Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                onPress={() => {
                  const uri = previewUri;
                  setPreviewUri(null);
                  onCapture(uri, mode);
                }}
                style={styles.previewBtn}
              >
                <Text style={[styles.previewBtnText, styles.previewBtnPrimary]}>
                  {mode === "scan" ? "Use Scan" : "Use Photo"}
                </Text>
              </Pressable>
            </View>
          </SafeAreaView>
        ) : !permission?.granted ? (
          <SafeAreaView edges={["top", "bottom"]} style={styles.permissionRoot}>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Close camera"
              onPress={onClose}
              style={styles.permCloseBtn}
            >
              <Ionicons name="close" size={26} color="#FFFFFF" />
            </Pressable>
            <Ionicons name="camera-outline" size={44} color="#2BB8CE" />
            <Text style={styles.permTitle}>Camera access required</Text>
            <Text style={styles.permBody}>
              Allow PassLuma to access your camera to{" "}
              {mode === "scan" ? "scan documents" : "take a photo"} and attach
              it to this item.
            </Text>
            <Pressable
              accessibilityRole="button"
              onPress={() => void requestPermission()}
              style={styles.permCta}
            >
              <Text style={styles.permCtaText}>Allow Camera</Text>
            </Pressable>
          </SafeAreaView>
        ) : (
          <View style={styles.cameraContainer}>
            <CameraView
              ref={cameraRef}
              style={StyleSheet.absoluteFill}
              facing={facing}
              flash={flash}
            />
            <SafeAreaView
              edges={["top", "bottom"]}
              style={styles.cameraOverlay}
              pointerEvents="box-none"
            >
              <View style={styles.topControls}>
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel={
                    flash === "on" ? "Turn flash off" : "Turn flash on"
                  }
                  onPress={() => setFlash((f) => (f === "on" ? "off" : "on"))}
                  style={styles.roundControl}
                >
                  <Ionicons
                    name={flash === "on" ? "flash" : "flash-off"}
                    size={22}
                    color="#FFFFFF"
                  />
                </Pressable>
                {mode === "scan" ? (
                  <View style={styles.scanBadge}>
                    <Text style={styles.scanBadgeText}>DOCUMENT</Text>
                  </View>
                ) : (
                  <View />
                )}
                <View style={styles.roundControlPlaceholder} />
              </View>

              {mode === "scan" ? (
                <View style={styles.scanGuideWrap} pointerEvents="none">
                  <View style={styles.scanFrame} />
                  <Text style={styles.scanHint}>
                    Position document within the frame
                  </Text>
                </View>
              ) : null}

              <View style={styles.bottomControls}>
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel="Close camera"
                  onPress={onClose}
                  style={styles.roundControl}
                >
                  <Ionicons name="close" size={24} color="#FFFFFF" />
                </Pressable>

                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel="Take photo"
                  disabled={capturing}
                  onPress={() => void handleShutter()}
                  style={({ pressed }) => [
                    styles.shutterOuter,
                    pressed && { transform: [{ scale: 0.94 }] },
                  ]}
                >
                  {capturing ? (
                    <ActivityIndicator size="small" color="#000000" />
                  ) : (
                    <View style={styles.shutterInner} />
                  )}
                </Pressable>

                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel="Switch camera"
                  onPress={() =>
                    setFacing((f) => (f === "back" ? "front" : "back"))
                  }
                  style={styles.roundControl}
                >
                  <Ionicons name="camera-reverse-outline" size={24} color="#FFFFFF" />
                </Pressable>
              </View>
            </SafeAreaView>
          </View>
        )}
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  root: {
    flex: 1,
    backgroundColor: "#000000",
  },
  cameraContainer: {
    flex: 1,
  },
  cameraOverlay: {
    flex: 1,
    justifyContent: "space-between",
    paddingHorizontal: 20,
    paddingVertical: 12,
  },
  topControls: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
  },
  roundControl: {
    width: 44,
    height: 44,
    borderRadius: 22,
    backgroundColor: "rgba(0,0,0,0.48)",
    alignItems: "center",
    justifyContent: "center",
  },
  roundControlPlaceholder: {
    width: 44,
    height: 44,
  },
  scanBadge: {
    backgroundColor: "rgba(14, 107, 123, 0.85)",
    paddingHorizontal: 12,
    paddingVertical: 5,
    borderRadius: 999,
  },
  scanBadgeText: {
    color: "#FFFFFF",
    fontSize: 12,
    fontWeight: "700",
    letterSpacing: 0.8,
  },
  scanGuideWrap: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 12,
    gap: 14,
  },
  scanFrame: {
    width: "92%",
    aspectRatio: 0.72,
    maxHeight: "76%",
    borderRadius: 16,
    borderWidth: 2,
    borderColor: "rgba(43, 184, 206, 0.85)",
    backgroundColor: "transparent",
  },
  scanHint: {
    color: "rgba(255,255,255,0.88)",
    fontSize: 14,
    fontWeight: "500",
    backgroundColor: "rgba(0,0,0,0.45)",
    paddingHorizontal: 12,
    paddingVertical: 6,
    borderRadius: 999,
    overflow: "hidden",
  },
  bottomControls: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 12,
    paddingBottom: 14,
  },
  shutterOuter: {
    width: 74,
    height: 74,
    borderRadius: 37,
    borderWidth: 4,
    borderColor: "#FFFFFF",
    alignItems: "center",
    justifyContent: "center",
    backgroundColor: "rgba(255,255,255,0.16)",
  },
  shutterInner: {
    width: 58,
    height: 58,
    borderRadius: 29,
    backgroundColor: "#FFFFFF",
  },
  previewRoot: {
    flex: 1,
    backgroundColor: "#000000",
  },
  previewImage: {
    flex: 1,
    width: "100%",
  },
  previewBar: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 24,
    paddingVertical: 18,
    backgroundColor: "rgba(0,0,0,0.85)",
  },
  previewBtn: {
    paddingVertical: 8,
    paddingHorizontal: 6,
  },
  previewBtnText: {
    color: "#FFFFFF",
    fontSize: 17,
    fontWeight: "500",
  },
  previewBtnPrimary: {
    color: "#2BB8CE",
    fontWeight: "700",
  },
  permissionRoot: {
    flex: 1,
    backgroundColor: "#13171B",
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 32,
    gap: 14,
  },
  permCloseBtn: {
    position: "absolute",
    top: 56,
    left: 20,
    width: 40,
    height: 40,
    borderRadius: 20,
    backgroundColor: "rgba(255,255,255,0.1)",
    alignItems: "center",
    justifyContent: "center",
  },
  permTitle: {
    color: "#F0F2F3",
    fontSize: 20,
    fontWeight: "700",
    marginTop: 4,
  },
  permBody: {
    color: "#9AA3AB",
    fontSize: 15,
    textAlign: "center",
    lineHeight: 22,
  },
  permCta: {
    marginTop: 8,
    backgroundColor: "#0E6B7B",
    paddingHorizontal: 24,
    paddingVertical: 13,
    borderRadius: 999,
  },
  permCtaText: {
    color: "#FFFFFF",
    fontSize: 16,
    fontWeight: "600",
  },
});
