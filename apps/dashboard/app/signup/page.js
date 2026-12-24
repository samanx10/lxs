import AuthForm from "@/components/AuthForm";

export const metadata = {
  title: "Create an account",
  description: "Create a Falsedoor account and start watching your decoys.",
};

export default function SignupPage() {
  return <AuthForm signup />;
}
